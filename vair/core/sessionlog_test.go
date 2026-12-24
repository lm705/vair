package core

import (
	"testing"
	"time"
)

func resetSessions(t *testing.T) {
	t.Helper()
	sessions.Lock()
	sessions.rows, sessions.loaded = nil, true
	sessions.Unlock()
	t.Cleanup(func() {
		sessions.Lock()
		sessions.rows, sessions.loaded = nil, false
		sessions.Unlock()
	})
}

// The log exists to answer "why did it move me off a server that was working",
// so the reason has to be the one the program acted on — and a connection that
// never came up is not a session to explain.
func TestTheSessionLogRecordsWhatEndedEachConnection(t *testing.T) {
	resetSessions(t)

	up := ConnState{
		Status: ConnConnected, Mode: ModeTUN, EntryName: "🇫🇮 Finland",
		StartedAt: time.Now().Add(-90 * time.Second),
	}
	noteSessionEndReason("auto: probe failed")
	noteSessionEnded(up, nil)

	rows := SessionLog()
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want the one session", len(rows))
	}
	if rows[0].Name != "🇫🇮 Finland" || rows[0].Mode != string(ModeTUN) {
		t.Errorf("row = %+v, want the connection that just ended", rows[0])
	}
	if rows[0].Reason != "auto: probe failed" {
		t.Errorf("reason = %q, want the one the caller gave", rows[0].Reason)
	}
	if rows[0].Seconds < 89 || rows[0].Seconds > 120 {
		t.Errorf("seconds = %d, want about ninety", rows[0].Seconds)
	}

	// Nobody said why: a plain disconnect is the honest default, not an empty
	// cell.
	noteSessionEnded(ConnState{Status: ConnConnected, Mode: ModeProxy, StartedAt: time.Now()}, nil)
	if rows = SessionLog(); rows[0].Reason != "disconnected" {
		t.Errorf("reason = %q, want the default", rows[0].Reason)
	}

	// Newest first, so the answer is at the top where it is looked for.
	if rows[1].Name != "🇫🇮 Finland" {
		t.Errorf("order = %q then %q, want the newest first", rows[0].Name, rows[1].Name)
	}

	// A connection that never came up leaves nothing behind.
	before := len(SessionLog())
	noteSessionEnded(ConnState{Status: ConnError, Mode: ModeProxy}, nil)
	noteSessionEnded(ConnState{Status: ConnConnected, Mode: ModeProxy}, nil) // no start time
	if after := len(SessionLog()); after != before {
		t.Errorf("rows = %d, want the %d there were: a session that never began is not one", after, before)
	}

	// A disconnect by hand marks the state "disconnecting" before tearing
	// anything down. That is still a session that happened — requiring
	// "connected" here dropped every one the user ended themselves.
	noteSessionEndReason("disconnected by hand")
	noteSessionEnded(ConnState{
		Status: ConnDisconnecting, Mode: ModeProxy, EntryName: "by hand",
		StartedAt: time.Now().Add(-30 * time.Second),
	}, nil)
	if rows = SessionLog(); rows[0].Name != "by hand" || rows[0].Reason != "disconnected by hand" {
		t.Errorf("row = %+v, want the session the user ended", rows[0])
	}
}

// A hundred rows, whatever happens — a server that flaps every twenty seconds
// must not turn the log into an archive.
func TestTheSessionLogIsBounded(t *testing.T) {
	resetSessions(t)
	for i := 0; i < sessionsKept+25; i++ {
		noteSessionEnded(ConnState{
			Status: ConnConnected, Mode: ModeProxy, EntryName: "flap",
			StartedAt: time.Now().Add(-time.Second),
		}, nil)
	}
	if n := len(SessionLog()); n != sessionsKept {
		t.Errorf("rows = %d, want the cap of %d", n, sessionsKept)
	}
}

// Erasing it is part of the feature: it is a record of when the machine was
// connected and to what.
func TestTheSessionLogCanBeErased(t *testing.T) {
	resetSessions(t)
	noteSessionEnded(ConnState{
		Status: ConnConnected, Mode: ModeProxy, EntryName: "one", StartedAt: time.Now().Add(-time.Minute),
	}, nil)
	if len(SessionLog()) != 1 {
		t.Fatal("nothing was recorded")
	}
	ClearSessionLog()
	if n := len(SessionLog()); n != 0 {
		t.Errorf("rows after clearing = %d", n)
	}
}

// Everything that ends a session says why, in words the window translates: a
// connection made in place of it and the program closing used to leave
// "disconnected".
func TestWhatEndsASessionIsNamed(t *testing.T) {
	up := func(name string) {
		cm := state.conn
		cm.mu.Lock()
		cm.state = ConnState{Status: ConnConnected, Mode: ModeProxy, EntryName: name, StartedAt: time.Now().Add(-time.Minute)}
		cm.mu.Unlock()
	}
	last := func(name, want string) {
		t.Helper()
		if row := SessionLog()[0]; row.Name != name || row.Reason != want {
			t.Errorf("last session %q ended with %q, want %q with %q", row.Name, row.Reason, name, want)
		}
	}
	up("closed")
	stopConnection("Vair was closed")
	last("closed", "Vair was closed")

	// A teardown with no session leaves no reason to the next one.
	stopConnection("Vair was closed")
	up("other")
	state.conn.actionMu.Lock()
	stopConnectionLocked(state.conn, false, false)
	state.conn.actionMu.Unlock()
	last("other", "disconnected")
}
