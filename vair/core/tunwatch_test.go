package core

import (
	"os/exec"
	"testing"
	"time"

	"vair/internal/tunclient"
)

// waitForStatus polls the connection state, because the watcher acts on its own
// goroutine and the point of these tests is that nobody had to ask it to.
func waitForStatus(t *testing.T, want ConnStatus, within time.Duration) ConnState {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if cs := state.conn.snap(); cs.Status == want {
			return cs
		}
		time.Sleep(10 * time.Millisecond)
	}
	cs := state.conn.snap()
	t.Fatalf("status = %q after %s, want %q", cs.Status, within, want)
	return cs
}

// connectedFixture puts the manager in the state a finished connect leaves it
// in, with a command that was never started (osutil.KillTree no-ops on those).
func connectedFixture(t *testing.T, iface string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("cmd") // never started: no process to kill
	// The row has to exist for the reason to land on it: connectionLost writes
	// the message onto the configuration's row, and only logs it when the row
	// is gone (a source refresh dropped it).
	raw := "vless://x@h:1#T"
	state.mu.Lock()
	state.tabEntries["watch-t"] = []*ConfigEntry{{Index: 0, Raw: raw, Name: "T"}}
	state.mu.Unlock()
	t.Cleanup(func() {
		state.mu.Lock()
		delete(state.tabEntries, "watch-t")
		state.mu.Unlock()
	})
	cm := state.conn
	cm.mu.Lock()
	cm.cmd = cmd
	cm.state = ConnState{
		Status: ConnConnected, Mode: ModeTUN, ConnRaw: raw, ConnTab: "watch-t", EntryName: "T",
		EntryIndex: 0, TUNIface: iface, StartedAt: time.Now(),
	}
	cm.mu.Unlock()
	t.Cleanup(func() {
		cm.mu.Lock()
		cm.cmd, cm.state = nil, ConnState{Status: ConnIdle, EntryIndex: -1}
		cm.mu.Unlock()
	})
	return cmd
}

// An engine that exits after the startup window used to go unnoticed: the exit
// channel was read only while connecting. The window kept saying connected
// while the machine was back on its ordinary route, showing the user's own
// address — which is exactly what it must not do.
func TestEngineExitEndsTheSession(t *testing.T) {
	cmd := connectedFixture(t, "")
	exitCh := make(chan error, 1)
	watchSession(state.conn, cmd, exitCh, "")

	exitCh <- nil // the engine is gone
	cs := waitForStatus(t, ConnError, 3*time.Second)
	if cs.ErrMsg == "" {
		t.Error("the session ended without saying why")
	}
}

// sing-box does not always exit when its adapter is removed underneath it, so
// a live process is not proof of a tunnel. This is the shape of the failure the
// ghost sweep used to cause.
func TestVanishedInterfaceEndsTheSession(t *testing.T) {
	old := tunWatchEvery
	tunWatchEvery = 20 * time.Millisecond
	defer func() { tunWatchEvery = old }()

	cmd := connectedFixture(t, "vair-does-not-exist")
	watchSession(state.conn, cmd, make(chan error, 1), "vair-does-not-exist")
	waitForStatus(t, ConnError, 3*time.Second)
}

// A disconnect is not a loss. stopConnectionLocked clears cm.cmd, and the
// watcher reads that as "the session I was following is over" — without it,
// every ordinary disconnect would raise "the engine stopped" over the top of
// the state the user asked for.
func TestOurOwnTeardownIsNotReportedAsALoss(t *testing.T) {
	cmd := connectedFixture(t, "")
	exitCh := make(chan error, 1)
	watchSession(state.conn, cmd, exitCh, "")

	cm := state.conn
	cm.mu.Lock()
	cm.cmd = nil
	cm.state = ConnState{Status: ConnIdle, EntryIndex: -1}
	cm.mu.Unlock()

	exitCh <- nil // the kill we just performed arrives here
	time.Sleep(200 * time.Millisecond)
	if cs := state.conn.snap(); cs.Status != ConnIdle {
		t.Errorf("status = %q after our own teardown, want idle", cs.Status)
	}
}

// Each of these is told late: by then another connection may be up, and the end
// of the one before it is not its end.
func TestOldNewsDoesNotEndTheNextSession(t *testing.T) {
	connectedFixture(t, "")
	old := state.conn.snap()
	old.StartedAt = old.StartedAt.Add(-time.Minute)
	gone := &tunclient.Client{}
	for name, tell := range map[string]func(){
		"the watch":   func() { connectionLost("the server stopped responding", sameSession(old)) },
		"the service": func() { tunnelLost(gone, "the tunnel engine stopped unexpectedly") },
		"the engine": func() {
			other := exec.Command("cmd")
			connectionLost("the engine stopped", func(cm *connManager) bool { return cm.cmd == other })
		},
	} {
		tell()
		if cs := state.conn.snap(); cs.Status != ConnConnected {
			t.Fatalf("%s: status = %q, want the session left alone", name, cs.Status)
		}
	}
}
