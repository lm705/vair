package core

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"vair/internal/link"

	"vair/internal/enginecfg"
)

// ─────────────────────────── log store ───────────────────────────
//
// In-memory ring buffer of recent log lines, shown in the UI's Logs panel.
// Sources: xray/sing-box stderr from the active connection ("xray"/"singbox")
// and Vair's own diagnostics ("vair", via vlog). Each new line is also pushed
// to clients as a lossy SSE "log" event so the panel updates live without
// blocking the broadcast path. The buffer is session-only (not persisted).

type logLine struct {
	N   int64  `json:"n"`   // counts up from 1; a window joins the buffer and the live lines by it
	T   int64  `json:"t"`   // unix millis
	Lvl string `json:"lvl"` // error | warn | info | raw
	Src string `json:"src"` // xray | singbox | vair
	Msg string `json:"msg"`
}

type logStore struct {
	mu      sync.Mutex
	lines   []logLine // ring buffer for the /api/logs snapshot
	pending []logLine // lines added since the last SSE flush
	n       int64     // number of the last line
	cap     int
	// Token-bucket rate limit for high-volume core output (see gate). A
	// verbose TUN connection can emit tens of thousands of "creating
	// connection" lines per second; without a cap they pile up in the ring,
	// the SSE batches, and the client's 1024-slot channel, spiking CPU and
	// RAM into the gigabytes. error/warn lines bypass the limit so failures
	// are never dropped.
	rlStart   time.Time
	rlCount   int
	rlDropped int

	// important is a SECOND, small ring holding only the lines that matter —
	// errors, warnings and Vair's own messages. The rate limit protects
	// INGESTION (error/warn always pass it) but not EVICTION: under a verbose
	// flood ~800 engine lines/second roll the 2000-line main ring in about two
	// seconds, so an error from ten seconds ago is already gone by the time you
	// look. Engine chatter can't reach this ring, so those lines survive.
	important    []logLine
	importantCap int

	// Optional file sink (Settings → System). Buffered on purpose: a flood
	// writes through one bufio flush every few seconds instead of thousands of
	// tiny writes. nil when the setting is off.
	file   *os.File
	fw     *bufio.Writer
	fBytes int64
	fPath  string
}

const (
	logRateInterval = 250 * time.Millisecond
	logRateLimit    = 200 // info/raw lines per interval (~800/s) before dropping
)

var logs = &logStore{cap: 2000, importantCap: 500}

// ansiRe matches ANSI SGR colour escapes (e.g. sing-box on Windows still
// emits them even when stderr is piped). We strip them before storing so the
// Logs panel shows clean text instead of "[31mERROR[0m".
var ansiRe = regexp.MustCompile("\x1b\\[[0-9;]*[a-zA-Z]")

func stripANSI(s string) string {
	// Fast path: most lines (all of xray's) carry no escapes, so skip the
	// regexp entirely unless an ESC byte is actually present. Matters under a
	// verbose flood where this runs tens of thousands of times per second.
	if strings.IndexByte(s, 0x1b) < 0 {
		return s
	}
	return ansiRe.ReplaceAllString(s, "")
}

// add records a line. It does NOT broadcast directly: under verbose logging a
// busy core (especially TUN, which routes all system traffic) can emit
// thousands of lines per second, and one SSE event per line froze the UI
// (every event = a JSON marshal on the server + a parse and DOM write on the
// client). Instead lines accumulate in `pending` and a ticker flushes them as
// a single batched event a few times per second — bounded work regardless of
// log volume. See logFlushLoop.
// push appends a line to both the ring buffer and the pending SSE batch.
// Caller must hold l.mu.
func (l *logStore) push(ln logLine) {
	l.n++
	ln.N = l.n
	l.lines = append(l.lines, ln)
	if len(l.lines) > 2*l.cap {
		// Amortised trim: let the slice grow to 2× cap, then drop the oldest
		// half in one copy. This keeps the per-add cost O(1) under a flood
		// instead of copying `cap` elements on every single line.
		l.lines = append(l.lines[:0], l.lines[len(l.lines)-l.cap:]...)
	}
	l.pending = append(l.pending, ln)
	if len(l.pending) > l.cap {
		// A flood between flushes: keep only the newest cap lines for the live
		// stream (the panel re-fetches the full snapshot on open anyway).
		l.pending = append(l.pending[:0], l.pending[len(l.pending)-l.cap:]...)
	}
	if isImportant(ln) {
		l.important = append(l.important, ln)
		if len(l.important) > 2*l.importantCap {
			l.important = append(l.important[:0], l.important[len(l.important)-l.importantCap:]...)
		}
	}
	l.writeFileLocked(ln)
}

// isImportant mirrors the panel's "important" filter: everything except the
// engines' [Info] narration.
func isImportant(ln logLine) bool {
	return ln.Lvl != "info" || ln.Src == "vair" || ln.Src == "test"
}

// add stores a pre-classified line (vlog/tlog and result summaries). Not
// rate-limited — these are low-volume and always worth keeping.
func (l *logStore) add(src, lvl, msg string) {
	msg = stripANSI(strings.TrimRight(msg, "\r\n"))
	if msg == "" {
		return
	}
	if lvl == "warning" {
		lvl = "warn" // the engines' word for it; the panel's filter and colours know one
	}
	ln := logLine{T: time.Now().UnixMilli(), Lvl: lvl, Src: src, Msg: msg}
	l.mu.Lock()
	l.push(ln)
	l.mu.Unlock()
}

// gate advances the rate-limit window and reports whether a high-volume core
// line should be kept. error/warn lines (isErrWarn) always pass; info/raw
// lines are capped at logRateLimit per window. Callers MUST evaluate this on
// the raw bytes BEFORE allocating a string (scanner.Text()), so each dropped
// line under a verbose flood costs almost nothing — no string, no GC churn.
// When a window rolls over with drops, one summary line is pushed so the user
// knows output was suppressed.
func (l *logStore) gate(isErrWarn bool) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.rlStart) >= logRateInterval {
		if l.rlDropped > 0 {
			l.push(logLine{T: now.UnixMilli(), Lvl: "warn", Src: "vair",
				Msg: fmt.Sprintf("… %d log lines suppressed (too fast — lower verbosity to see all)", l.rlDropped)})
		}
		l.rlStart = now
		l.rlCount = 0
		l.rlDropped = 0
	}
	if isErrWarn {
		return true
	}
	if l.rlCount >= logRateLimit {
		l.rlDropped++
		return false
	}
	l.rlCount++
	return true
}

// flush emits the lines accumulated since the last flush as one batched,
// lossy SSE "log" event (payload is an array). Returns quickly when idle.
func (l *logStore) flush() {
	l.mu.Lock()
	if len(l.pending) == 0 {
		l.mu.Unlock()
		return
	}
	batch := make([]logLine, len(l.pending))
	copy(batch, l.pending)
	l.pending = l.pending[:0]
	l.mu.Unlock()
	state.broadcast(SSEEvent{Type: "log", Payload: batch, Lossy: true})
}

// logFlushLoop drives periodic batched delivery of buffered log lines.
func logFlushLoop() {
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for range tick.C {
		logs.flush()
	}
}

func (l *logStore) snapshot() []logLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.lines)
	if n > l.cap {
		n = l.cap
	}
	out := make([]logLine, n)
	copy(out, l.lines[len(l.lines)-n:])
	return out
}

func (l *logStore) clear() {
	l.mu.Lock()
	// Drop the backing arrays (not just reslice) so a buffer that grew under a
	// flood is actually reclaimed by the GC.
	l.lines = nil
	l.pending = nil
	l.important = nil
	l.mu.Unlock()
}

// hasLevelWord reports whether a level word (ERROR, WARN, …) appears in the
// line as a word rather than as a fragment of something else. The infamous
// something else: sing-box's DNS answers — "dns: exchanged example.org NOERROR
// 171" — which the old substring test classified as errors, letting ordinary
// debug narration bypass the rate gate and evict real errors from the
// important-lines ring.
//
// A word starts at the start of the line, after a non-letter, or — the one
// lettered exception — after the 'm' that closes an ANSI SGR colour sequence:
// sing-box on Windows colours its level words even into a pipe (see ansiRe),
// so "\x1b[31mERROR" is an error and must not be filed under its colour code.
//
// Deliberately no right-boundary test: the formats this reads are known
// ("ERROR [id]", "FATAL[0000]", " WARN "), and WARN inside WARNING should
// match anyway. Allocation-free — it runs on every line of a verbose flood,
// on raw scanner bytes as well as strings, hence the generic.
func hasLevelWord[T ~string | ~[]byte](s T, word string) bool {
	n, w := len(s), len(word)
scan:
	for i := 0; i+w <= n; i++ {
		for k := 0; k < w; k++ {
			if s[i+k] != word[k] {
				continue scan
			}
		}
		if levelWordBoundary(s, i) {
			return true
		}
	}
	return false
}

func levelWordBoundary[T ~string | ~[]byte](s T, i int) bool {
	if i == 0 {
		return true
	}
	c := s[i-1]
	if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
		return true
	}
	if c != 'm' {
		return false
	}
	// Walk back over the SGR parameters ("31", "0;91", …) to the "\x1b[" that
	// opened them; only then is the 'm' a colour code and not a word.
	k := i - 2
	for k >= 0 && (s[k] == ';' || s[k] >= '0' && s[k] <= '9') {
		k--
	}
	return k >= 1 && s[k] == '[' && s[k-1] == 0x1b
}

// parseLevel classifies a raw stderr line by source so the UI can colour it.
// xray uses bracketed tags ([Warning]/[Info]/[Error]); sing-box prints the
// level word (WARN/INFO/ERROR/FATAL/DEBUG). Unrecognised lines are "raw".
//
// DEBUG files under "info" on purpose: isImportant keeps everything that is
// not "info", so a debug line left as "raw" would sit in the important ring —
// the ring that exists to survive exactly this kind of flood.
func parseLevel(src, line string) string {
	switch {
	case strings.Contains(line, "[Error]") || strings.Contains(line, "[Fatal]") ||
		hasLevelWord(line, "ERROR") || hasLevelWord(line, "FATAL") ||
		hasLevelWord(line, "PANIC") || hasLevelWord(line, "panic:"):
		return "error"
	case strings.Contains(line, "[Warning]") || hasLevelWord(line, "WARN"):
		return "warn"
	case strings.Contains(line, "[Info]") || hasLevelWord(line, "INFO") || hasLevelWord(line, "DEBUG"):
		return "info"
	}
	return "raw"
}

// xray's bracketed tags, as bytes for the gate. sing-box's words go through
// hasLevelWord, which needs no byte copies of its own.
var xrayErrWarnTags = [][]byte{[]byte("[Error]"), []byte("[Fatal]"), []byte("[Warning]")}

// levelErrWarnBytes mirrors parseLevel's error/warn cases on raw scanner bytes,
// so the rate gate can classify a line WITHOUT allocating a string. Only the
// lines we actually keep get a string (scanner.Text()) allocated.
func levelErrWarnBytes(b []byte) bool {
	for _, t := range xrayErrWarnTags {
		if bytes.Contains(b, t) {
			return true
		}
	}
	return hasLevelWord(b, "ERROR") || hasLevelWord(b, "FATAL") ||
		hasLevelWord(b, "PANIC") || hasLevelWord(b, "panic:") || hasLevelWord(b, "WARN")
}

// vlog records a Vair diagnostic: still printed to stderr (for console /
// LEGACY runs) and also pushed into the log store / SSE stream so it shows
// in the UI Logs panel. level is "error" | "warn" | "info".
func vlog(level, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintln(os.Stderr, msg)
	logs.add("vair", level, msg)
}

// The packages that read links and build the engines' configurations have a line
// to say now and then; it goes where vlog's do.
func init() { link.Logf, enginecfg.Logf = vlog, vlog }

// logTestsEnabled reports whether the "Log speed/ping tests" setting is on.
func logTestsEnabled() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.LogTests
}

// nodeLogLabel is a short human label for a node used to prefix its test-core
// log lines, so interleaved output from concurrent probes stays attributable.
func nodeLogLabel(n *link.Node) string {
	if n == nil {
		return "?"
	}
	if s := strings.TrimSpace(n.Name); s != "" {
		return s
	}
	if n.Host != "" {
		return fmt.Sprintf("%s:%d", n.Host, n.Port)
	}
	return string(n.Kind)
}

// tlog records a ping/speed test result into the Logs panel, but only when
// the "Log speed/ping tests" setting is on (off by default — bulk tests can
// produce hundreds of lines). Tagged with the "test" source so it can be
// filtered separately from connection/core output.
func tlog(format string, args ...interface{}) {
	if !logTestsEnabled() {
		return
	}
	logs.add("test", "info", fmt.Sprintf(format, args...))
}

// lineSink is an io.Writer that splits a test core's output stream into lines
// and pushes each into the Logs panel under the "test" source, prefixed with
// the config name (bulk tests run many cores concurrently, so the name keeps
// interleaved lines attributable). engine is "xray"/"singbox" for level
// classification. Used only while the LogTests setting is on.
type lineSink struct {
	engine, name string
	buf          []byte
}

func (w *lineSink) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		raw := w.buf[:i]
		keep := !emptyHTTPConnection(w.engine, raw) && logs.gate(levelErrWarnBytes(raw))
		var line string
		if keep {
			line = strings.TrimRight(string(raw), "\r")
		}
		w.buf = w.buf[i+1:]
		if keep && strings.TrimSpace(line) != "" {
			logs.add("test", parseLevel(w.engine, line), "["+w.name+"] "+line)
		}
	}
	return len(p), nil
}

// offerToCounters hands one raw line of engine output to the two things that
// read the engines' log rather than the network: the rule counters and the
// connections panel.
//
// Called BEFORE the rate gate, always. The gate exists to keep the log panel
// readable under a flood; a line dropped there must not also vanish from a
// counter, which would undercount exactly when there is most to count.
//
// Both readers, not just the counters. In TUN the connections panel has no
// other source — the traffic never passes through us — and it is on by default
// while rule statistics are not, so asking only about statistics left the panel
// empty for everyone who had turned on nothing but verbose logs. The byte test
// comes first, so a flood of lines neither one wants still costs no string.
//
// The TUN paths read their engine's stderr themselves (they keep a crash tail
// and a file beside it), so this is called from there as well as from
// pumpProcLog — every line of engine output goes past it exactly once.
func offerToCounters(src string, raw []byte) {
	if !engineLineOfInterest(src, raw) {
		return
	}
	if ruleStatsEnabled() || connectionsWatched() {
		noteEngineLine(src, string(raw))
	}
}

// debugToken is how sing-box stamps a debug line. xray has no such level, so
// the test is only asked of sing-box output.
var debugToken = []byte(" DEBUG ")

// emptyHTTPConnection reports a line sing-box's HTTP inbound prints, at ERROR,
// when a program opens a connection to the local HTTP proxy and closes it
// without sending a request:
//
//	… ERROR [3579582791 26ms] inbound/http[http-in]: process connection from 127.0.0.1:54529: read http request: EOF
//
// Vair does that itself on every start (waitForPort checks that the port is
// up), and browsers do it when they close a connection they opened ahead of
// time and never used. Nothing failed: the SOCKS and mixed inbounds and xray
// say nothing in the same case. Kept, the line only sent people looking for a
// fault in a connection that works. A request that does fail is printed
// differently and stays.
func emptyHTTPConnection(src string, raw []byte) bool {
	return src == "singbox" &&
		bytes.HasSuffix(bytes.TrimRight(raw, "\r"), emptyHTTPConnTail) &&
		bytes.Contains(raw, emptyHTTPConnInbound)
}

var (
	emptyHTTPConnTail    = []byte(": read http request: EOF")
	emptyHTTPConnInbound = []byte(" inbound/http[")
)

// engineLineWanted reports whether a line of engine output belongs in the log
// at all — the panel, the file, the SSE stream.
//
// "Count rule matches" runs sing-box at debug, because the line naming the rule
// that matched is printed at no lower level. That is a request for a COUNTER,
// not for a wall of narration, and the narration arrived anyway: every DNS
// exchange, every fakeip lookup, several lines per connection, while "Verbose
// logs" sat switched off and looked broken. The counters read the line first
// (offerToCounters, always), so nothing is lost by refusing to store it.
//
// Errors and warnings are not dropped here, the caller has already asked the
// gate about those separately — except the one error that reports no fault,
// see emptyHTTPConnection.
func engineLineWanted(src string, raw []byte) bool {
	if emptyHTTPConnection(src, raw) {
		return false
	}
	if src != "singbox" || !bytes.Contains(raw, debugToken) {
		return true
	}
	settingsMu.RLock()
	verbose := appSettings.VerboseLogs
	settingsMu.RUnlock()
	return verbose
}

// pumpProcLog reads a child process's stderr pipe line-by-line into the log
// store, tagged by source ("xray"/"singbox"). It also feeds each line to the
// optional sink (used by the connection paths to keep a rolling tail for the
// crash-error message). Returns when the pipe closes (process exit).
func pumpProcLog(src string, pipe io.Reader, sink func(string)) {
	if pipe == nil {
		return
	}
	scanner := bufio.NewScanner(pipe)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		offerToCounters(src, scanner.Bytes())
		// Drop/keep decisions on the raw bytes first — no string allocation for
		// the lines we drop under a verbose flood (the bulk of them).
		if !engineLineWanted(src, scanner.Bytes()) {
			continue
		}
		if !logs.gate(levelErrWarnBytes(scanner.Bytes())) {
			continue
		}
		line := scanner.Text()
		if sink != nil {
			sink(line)
		}
		logs.add(src, parseLevel(src, line), line)
	}
}

// ─────────────────────── optional file sink ──────────────────────
//
// OFF by default, and deliberately so: the engines' access lines record WHICH
// HOSTS were visited, so a log on disk is a browsing record that doesn't exist
// otherwise. It's a debugging aid the user opts into (Settings → System), not
// something we do behind their back.
//
// Cost when enabled: writes go through a bufio.Writer flushed on a ticker, so
// even the worst case (the rate limit caps kept lines at ~800/s ≈ 120 KB/s)
// lands as a handful of sequential writes per second. The file is capped and
// rotated, so it can never grow without bound.
const (
	logFileMax   = 5 << 20 // rotate at 5 MiB
	logFileFlush = 2 * time.Second
)

func logFilePath() string { return runtimePath("vair.log") }

// writeFileLocked appends one line to the file sink. Caller holds l.mu.
func (l *logStore) writeFileLocked(ln logLine) {
	if l.fw == nil {
		return
	}
	s := time.UnixMilli(ln.T).Format("2006-01-02 15:04:05.000") + " [" + ln.Lvl + "] " + ln.Src + ": " + ln.Msg + "\n"
	n, err := l.fw.WriteString(s)
	if err != nil {
		return
	}
	l.fBytes += int64(n)
	if l.fBytes >= logFileMax {
		l.rotateLocked()
	}
}

// rotateLocked keeps ONE previous file (vair.log.1), so the sink costs at most
// ~10 MiB on disk regardless of how long it runs.
func (l *logStore) rotateLocked() {
	if l.file == nil {
		return
	}
	l.fw.Flush()   //nolint:errcheck
	l.file.Close() //nolint:errcheck
	l.fw, l.file = nil, nil
	os.Remove(l.fPath + ".1")        //nolint:errcheck
	os.Rename(l.fPath, l.fPath+".1") //nolint:errcheck
	l.openFileLocked(l.fPath)
}

// openFileLocked starts (or restarts) the sink. Caller holds l.mu.
func (l *logStore) openFileLocked(path string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	st, _ := f.Stat()
	l.file, l.fw, l.fPath = f, bufio.NewWriterSize(f, 32<<10), path
	if st != nil {
		l.fBytes = st.Size()
	}
}

// SetFileLogging turns the file sink on or off. Enabling starts the flush
// ticker; disabling flushes and closes, leaving the file in place.
func SetFileLogging(on bool) {
	logs.mu.Lock()
	defer logs.mu.Unlock()
	if on {
		if logs.fw != nil {
			return // already on
		}
		os.MkdirAll(runtimeDirPath(), 0o700) //nolint:errcheck
		logs.openFileLocked(logFilePath())
		if logs.fw != nil {
			go logFlushTicker()
			logs.push(logLine{T: time.Now().UnixMilli(), Lvl: "warn", Src: "vair",
				Msg: "file logging ON — " + logFilePath() + " (contains visited hosts)"})
		}
		return
	}
	if logs.fw == nil {
		return
	}
	logs.fw.Flush()   //nolint:errcheck
	logs.file.Close() //nolint:errcheck
	logs.fw, logs.file = nil, nil
}

// logFlushTicker pushes the buffer to disk periodically; it exits once the sink
// is turned off (fw == nil), so a toggle never leaves a goroutine behind.
func logFlushTicker() {
	t := time.NewTicker(logFileFlush)
	defer t.Stop()
	for range t.C {
		logs.mu.Lock()
		if logs.fw == nil {
			logs.mu.Unlock()
			return
		}
		logs.fw.Flush() //nolint:errcheck
		logs.mu.Unlock()
	}
}

// LogFilePath is what the settings UI shows next to the toggle.
func LogFilePath() string { return logFilePath() }

// ImportantLogs returns the important-only ring (errors, warnings and Vair's
// own messages) — the panel reads this in "important" mode so a verbose flood
// can't evict them.
func ImportantLogs() []LogLine {
	logs.mu.Lock()
	src := logs.important
	if len(src) > logs.importantCap {
		src = src[len(src)-logs.importantCap:]
	}
	out := make([]LogLine, len(src))
	for i, l := range src {
		out[i] = LogLine(l)
	}
	logs.mu.Unlock()
	return out
}
