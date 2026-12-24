package core

import (
	"sync"
	"time"

	"vair/internal/configdb"
)

// What was connected, for how long, and how it ended.
//
// The question this answers is the one nobody could answer the next morning:
// "it was working, why did it move me off it?" Everything that knew was
// transient — the connections panel lives until the program closes, the log
// panel is a ring buffer, and logging to a file is off by default and would
// record every visited host to answer a question about six lines.
//
// So the six lines are kept instead. One row per session, a hundred of them,
// nothing about traffic contents: when it started, what it was, in which mode,
// how long it held, and the reason the program itself gave for the end.
//
// It is on this computer and clearable from the panel that shows it — a record
// of when you were connected and to what is worth being able to erase.

// sessionsKept is how many sessions the log holds. A hundred is weeks of
// ordinary use and a bad evening of a flapping server, and it is bounded either
// way.
const sessionsKept = 100

// SessionRow is one connection, from the moment it came up to the moment it
// ended.
type SessionRow struct {
	StartedAt int64  `json:"started_at"` // unix seconds
	Seconds   int    `json:"seconds"`    // how long it held
	Name      string `json:"name"`
	Mode      string `json:"mode"`
	// Reason is what ended it, in the program's own words ("disconnected",
	// "the server stopped responding", "auto: switched to a faster server").
	Reason string `json:"reason"`
	Up     int64  `json:"up"`
	Down   int64  `json:"down"`
}

// sessionEnd carries the reason for the teardown that is about to happen.
//
// The teardown itself is one funnel (stopConnectionLocked) and knows only that
// it is tearing down; the caller is the one that knows why. Every caller that
// sets this does so while holding actionMu, which the teardown also holds, so
// the value cannot belong to another teardown by the time it is read.
var sessionEnd = struct {
	sync.Mutex
	why string
}{}

// noteSessionEndReason tells the next teardown what to write down. Call it while
// holding actionMu, immediately before tearing the connection down.
func noteSessionEndReason(why string) {
	sessionEnd.Lock()
	sessionEnd.why = why
	sessionEnd.Unlock()
}

// takeSessionEndReason reads and clears it. An empty one means nobody said, and
// a plain disconnect is the honest default.
func takeSessionEndReason() string {
	sessionEnd.Lock()
	why := sessionEnd.why
	sessionEnd.why = ""
	sessionEnd.Unlock()
	if why == "" {
		return "disconnected"
	}
	return why
}

// noteSessionEnded records a finished session. Called from the teardown with the
// state it is about to clear, so nothing has to be remembered while a connection
// runs.
func noteSessionEnded(cs ConnState, counter *trafficCounter) {
	// A start time is what says this was a session: it is set when the state
	// becomes connected and nowhere else, so a connect that failed on the way up
	// has none and leaves no row. The status is NOT the test — a disconnect by
	// hand marks the state "disconnecting" before it tears anything down, and
	// requiring "connected" here dropped exactly the sessions the user ended
	// themselves. The teardown funnel refuses an idle state before this is
	// reached, so one session cannot be recorded twice.
	if cs.StartedAt.IsZero() {
		return
	}
	row := SessionRow{
		StartedAt: cs.StartedAt.Unix(),
		Seconds:   int(time.Since(cs.StartedAt).Seconds()),
		Name:      cs.EntryName,
		Mode:      string(cs.Mode),
		Reason:    takeSessionEndReason(),
	}
	if counter != nil {
		if !statsEnabled() {
			skipUncounted(counter) // up to a second of it, since the last tick
		}
		row.Up, row.Down = counter.counted()
	}
	sessions.Lock()
	sessions.rows = append(sessions.rows, row)
	if len(sessions.rows) > sessionsKept {
		sessions.rows = append([]SessionRow(nil), sessions.rows[len(sessions.rows)-sessionsKept:]...)
	}
	sessions.Unlock()
	if store != nil {
		store.AddSession(configdb.Session(row), sessionsKept)
	}
}

// sessions is the log in memory, oldest first. Loaded from the store at
// startup, so the answer survives a restart — which is most of the point.
var sessions = struct {
	sync.Mutex
	rows   []SessionRow
	loaded bool
}{}

// SessionLog returns the log, newest first.
func SessionLog() []SessionRow {
	sessions.Lock()
	defer sessions.Unlock()
	if !sessions.loaded && store != nil {
		for _, r := range store.Sessions() {
			sessions.rows = append(sessions.rows, SessionRow(r))
		}
		sessions.loaded = true
	}
	out := make([]SessionRow, 0, len(sessions.rows))
	for i := len(sessions.rows) - 1; i >= 0; i-- {
		out = append(out, sessions.rows[i])
	}
	return out
}

// ClearSessionLog forgets every recorded session.
func ClearSessionLog() {
	sessions.Lock()
	sessions.rows = nil
	sessions.loaded = true
	sessions.Unlock()
	if store != nil {
		store.ClearSessions()
	}
}
