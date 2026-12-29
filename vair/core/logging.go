package core

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"vair/internal/configdb"
	"vair/internal/enginecfg"
	"vair/internal/link"
	"vair/internal/logbuf"
	"vair/internal/subscription"

	"vair/internal/osutil"

	"vair/internal/selfupdate"
)

// ─────────────────────────── log store ───────────────────────────
//
// In-memory ring buffer (internal/logbuf) of recent log lines, shown in the UI's Logs panel.
// Sources: xray/sing-box stderr from the active connection ("xray"/"singbox")
// and Vair's own diagnostics ("vair", via vlog). Each new line is also pushed
// to clients as a lossy SSE "log" event so the panel updates live without
// blocking the broadcast path. The buffer is session-only (not persisted).

var logs = logbuf.New(2000, 500)

// logFlushLoop drives periodic batched delivery of buffered log lines.
func logFlushLoop() {
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for range tick.C {
		if batch := logs.Take(); batch != nil {
			state.broadcast(SSEEvent{Type: "log", Payload: batch, Lossy: true})
		}
	}
}

// vlog records a Vair diagnostic: still printed to stderr (for console /
// LEGACY runs) and also pushed into the log store / SSE stream so it shows
// in the UI Logs panel. level is "error" | "warn" | "info".
func vlog(level, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintln(os.Stderr, msg)
	logs.Add("vair", level, msg)
}

// The packages that read links and build the engines' configurations have a line
// to say now and then; it goes where vlog's do.
func init() {
	link.Logf, enginecfg.Logf, subscription.Logf = vlog, builderLog, vlog
	selfupdate.Logf, configdb.Logf = vlog, vlog
}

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
	logs.Add("test", "info", fmt.Sprintf(format, args...))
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
		keep := !logbuf.EmptyHTTPConnection(w.engine, raw) && logs.Gate(logbuf.IsErrWarn(raw))
		var line string
		if keep {
			line = strings.TrimRight(string(raw), "\r")
		}
		w.buf = w.buf[i+1:]
		if keep && strings.TrimSpace(line) != "" {
			logs.Add("test", logbuf.ParseLevel(w.engine, line), "["+w.name+"] "+line)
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
// pumpProcLog — every line of the engine that chooses the routes goes past it
// exactly once.
func offerToCounters(src string, raw []byte) {
	if !engineLineOfInterest(src, raw) {
		return
	}
	if ruleStatsEnabled() || connectionsWatched() {
		noteEngineLine(src, string(raw))
	}
}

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
// see logbuf.EmptyHTTPConnection.
func engineLineWanted(src string, raw []byte) bool {
	if logbuf.EmptyHTTPConnection(src, raw) {
		return false
	}
	if !logbuf.IsDebug(src, raw) {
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
// crash-error message), and to the counters when the engine is the one that
// chooses the routes. Returns when the pipe closes (process exit).
func pumpProcLog(src string, pipe io.Reader, routes bool, sink func(string)) {
	if pipe == nil {
		return
	}
	scanner := bufio.NewScanner(pipe)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		if routes {
			if !lineForUser(src, scanner.Bytes()) {
				continue
			}
			offerToCounters(src, scanner.Bytes())
		}
		// Drop/keep decisions on the raw bytes first — no string allocation for
		// the lines we drop under a verbose flood (the bulk of them).
		if !engineLineWanted(src, scanner.Bytes()) {
			continue
		}
		if !logs.Gate(logbuf.IsErrWarn(scanner.Bytes())) {
			continue
		}
		line := scanner.Text()
		if sink != nil {
			sink(line)
		}
		logs.Add(src, logbuf.ParseLevel(src, line), line)
	}
	// A line too long to read ends the loop; an engine nobody reads would stop
	// at its next one.
	io.Copy(io.Discard, pipe) //nolint:errcheck
}

func logFilePath() string { return osutil.RuntimePath("vair.log") }

// SetFileLogging follows the "Save logs to a file" setting. The file names the
// sites that were visited, so with the setting off there is none on disk: one
// written before goes too.
func SetFileLogging(on bool) {
	if !on {
		logs.RemoveFile(logFilePath())
		return
	}
	os.MkdirAll(osutil.RuntimeDir(), 0o700) //nolint:errcheck
	if logs.StartFile(logFilePath()) {
		logs.Add("vair", "warn", "file logging ON — "+logFilePath()+" (contains visited hosts)")
	}
}

// LogFilePath is what the settings UI shows next to the toggle.
func LogFilePath() string { return logFilePath() }
