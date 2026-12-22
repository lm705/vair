// Package logbuf keeps the recent lines of the program's log: a ring in memory
// for the Logs panel, a small second one for the lines that matter, and, when
// the user asks for it, a file. It also reads the level off a line of xray or
// sing-box output. It knows nothing of the settings or the engines' lives.
package logbuf

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// Line is one line of the log, as the interface gets it.
type Line struct {
	N   int64  `json:"n"`   // counts up from 1 and is never given twice; a window joins the buffer and the live lines by it
	T   int64  `json:"t"`   // unix millis
	Lvl string `json:"lvl"` // error | warn | info | raw
	Src string `json:"src"` // xray | singbox | vair | test
	Msg string `json:"msg"`
}

// Store holds the lines. Make one with New.
type Store struct {
	mu      sync.Mutex
	lines   []Line // ring buffer for the snapshot
	pending []Line // lines added since the last Take
	n       int64  // number of the last line
	cap     int
	// Token-bucket rate limit for high-volume core output (see Gate). A
	// verbose TUN connection can emit tens of thousands of "creating
	// connection" lines per second; without a cap they pile up in the ring,
	// the batches sent to the windows, and the client's 1024-slot channel, spiking CPU and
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
	important    []Line
	importantCap int

	// Optional file sink (Settings → System). Buffered on purpose: a flood
	// writes through one bufio flush every few seconds instead of thousands of
	// tiny writes. nil when the setting is off.
	file   *os.File
	fw     *bufio.Writer
	fBytes int64
	stop   chan struct{} // ends the ticker of the file being written
	fPath  string
}

// New returns an empty store of size lines, important of them in the ring for
// the ones that matter.
func New(size, important int) *Store {
	return &Store{cap: size, importantCap: important}
}

const (
	rateInterval = 250 * time.Millisecond
	rateLimit    = 200 // info/raw lines per interval (~800/s) before dropping
)

// push appends a line to both the ring buffer and the pending batch.
// Caller must hold l.mu.
func (l *Store) push(ln Line) {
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
func isImportant(ln Line) bool {
	return ln.Lvl != "info" || ln.Src == "vair" || ln.Src == "test"
}

// Add stores a line whose level is known. Not rate-limited: an engine's output
// asks Gate first, and the program's own lines are few and always worth keeping.
//
// It does NOT send the line to the windows. A busy core (especially TUN, which
// routes all system traffic) can emit thousands of lines per second under
// verbose logging, and one event per line froze the UI (a JSON marshal here, a
// parse and a DOM write there). The lines wait for Take, which a ticker calls a
// few times per second: bounded work regardless of log volume.
func (l *Store) Add(src, lvl, msg string) {
	msg = StripANSI(strings.TrimRight(msg, "\r\n"))
	if msg == "" {
		return
	}
	if lvl == "warning" {
		lvl = "warn" // the engines' word for it; the panel's filter and colours know one
	}
	ln := Line{T: time.Now().UnixMilli(), Lvl: lvl, Src: src, Msg: msg}
	l.mu.Lock()
	l.push(ln)
	l.mu.Unlock()
}

// Gate advances the rate-limit window and reports whether a high-volume core
// line should be kept. error/warn lines (isErrWarn) always pass; info/raw
// lines are capped at rateLimit per window. Callers MUST evaluate this on
// the raw bytes BEFORE allocating a string (scanner.Text()), so each dropped
// line under a verbose flood costs almost nothing — no string, no GC churn.
// When a window rolls over with drops, one summary line is pushed so the user
// knows output was suppressed.
func (l *Store) Gate(isErrWarn bool) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.rlStart) >= rateInterval {
		if l.rlDropped > 0 {
			l.push(Line{T: now.UnixMilli(), Lvl: "warn", Src: "vair",
				Msg: fmt.Sprintf("… %d log lines suppressed (too fast — lower verbosity to see all)", l.rlDropped)})
		}
		l.rlStart = now
		l.rlCount = 0
		l.rlDropped = 0
	}
	if isErrWarn {
		return true
	}
	if l.rlCount >= rateLimit {
		l.rlDropped++
		return false
	}
	l.rlCount++
	return true
}

// Take returns the lines added since the last call, or nil when there are none.
func (l *Store) Take() []Line {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.pending) == 0 {
		return nil
	}
	batch := make([]Line, len(l.pending))
	copy(batch, l.pending)
	l.pending = l.pending[:0]
	return batch
}

// Snapshot is the main ring, oldest line first.
func (l *Store) Snapshot() []Line {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.lines)
	if n > l.cap {
		n = l.cap
	}
	out := make([]Line, n)
	copy(out, l.lines[len(l.lines)-n:])
	return out
}

// Important is the ring of the lines that matter: errors, warnings and Vair's
// own messages. The panel reads it in "important" mode, so a verbose flood
// can't evict them.
func (l *Store) Important() []Line {
	l.mu.Lock()
	defer l.mu.Unlock()
	src := l.important
	if len(src) > l.importantCap {
		src = src[len(src)-l.importantCap:]
	}
	out := make([]Line, len(src))
	copy(out, src)
	return out
}

// Clear empties the log in memory. The numbering goes on, and the file stays.
func (l *Store) Clear() {
	l.mu.Lock()
	// Drop the backing arrays (not just reslice) so a buffer that grew under a
	// flood is actually reclaimed by the GC.
	l.lines = nil
	l.pending = nil
	l.important = nil
	l.mu.Unlock()
}
