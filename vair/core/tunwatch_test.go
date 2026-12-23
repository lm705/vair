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
// in, and returns the session's number and two engines that were never started:
// one ends when its gone is closed.
func connectedFixture(t *testing.T, iface string) (session uint64, engines []*engineProc) {
	t.Helper()
	engines = []*engineProc{
		{name: "sing-box", cmd: &exec.Cmd{}, gone: make(chan struct{})},
		{name: "xray", cmd: &exec.Cmd{}, gone: make(chan struct{})},
	}
	session = lastSession.Add(1)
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
	cm.state = ConnState{
		Session: session, Status: ConnConnected, Mode: ModeTUN, ConnRaw: raw, ConnTab: "watch-t", EntryName: "T",
		EntryIndex: 0, TUNIface: iface, StartedAt: time.Now(),
	}
	cm.mu.Unlock()
	t.Cleanup(func() {
		cm.mu.Lock()
		cm.state = ConnState{Status: ConnIdle, EntryIndex: -1}
		cm.mu.Unlock()
	})
	return session, engines
}

// An engine that exits after the startup window used to go unnoticed: the exit
// channel was read only while connecting. The window kept saying connected
// while the machine was back on its ordinary route, showing the user's own
// address — which is exactly what it must not do.
//
// Either of the two engines of a session counts: with xray gone the tunnel
// stands and carries nothing.
func TestEngineExitEndsTheSession(t *testing.T) {
	for i := range 2 {
		session, engines := connectedFixture(t, "")
		watchSession(state.conn, session, engines, "")

		close(engines[i].gone)
		cs := waitForStatus(t, ConnError, 3*time.Second)
		if cs.ErrMsg == "" {
			t.Errorf("%s: the session ended without saying why", engines[i].name)
		}
	}
}

// The reason is said also when the configuration has left its tab meanwhile, as
// it does when the source is refreshed.
func TestALossIsExplainedWithTheRowGone(t *testing.T) {
	connectedFixture(t, "")
	state.mu.Lock()
	state.tabEntries["watch-t"] = nil
	state.mu.Unlock()
	connectionLost("the engine stopped", sameSession(state.conn.snap()))
	if cs := state.conn.snap(); cs.Status != ConnError || cs.ErrMsg != "the engine stopped" || cs.EntryName != "T" || cs.EntryIndex != -1 {
		t.Errorf("state = %+v", cs)
	}
}

// sing-box does not always exit when its adapter is removed underneath it, so
// a live process is not proof of a tunnel. This is the shape of the failure the
// ghost sweep used to cause.
func TestVanishedInterfaceEndsTheSession(t *testing.T) {
	old := tunWatchEvery
	tunWatchEvery = 20 * time.Millisecond
	defer func() { tunWatchEvery = old }()

	session, engines := connectedFixture(t, "vair-does-not-exist")
	watchSession(state.conn, session, engines, "vair-does-not-exist")
	waitForStatus(t, ConnError, 3*time.Second)
}

// A disconnect is not a loss. The watcher's session is not the one that is up
// any more, and it reads that as the end of its job — without it,
// every ordinary disconnect would raise "the engine stopped" over the top of
// the state the user asked for.
func TestOurOwnTeardownIsNotReportedAsALoss(t *testing.T) {
	session, engines := connectedFixture(t, "")
	watchSession(state.conn, session, engines, "")

	cm := state.conn
	cm.mu.Lock()
	cm.state = ConnState{Status: ConnIdle, EntryIndex: -1}
	cm.mu.Unlock()

	close(engines[0].gone) // the kill we just performed arrives here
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
	old.Session--
	gone := &tunclient.Client{}
	for name, tell := range map[string]func(){
		"the watch":   func() { connectionLost("the server stopped responding", sameSession(old)) },
		"the service": func() { tunnelLost(gone, "the tunnel engine stopped unexpectedly") },
		"the engine": func() {
			engine := &engineProc{name: "xray", cmd: &exec.Cmd{}, gone: make(chan struct{})}
			watchSession(state.conn, old.Session, []*engineProc{engine}, "")
			close(engine.gone)
			time.Sleep(100 * time.Millisecond)
		},
	} {
		tell()
		if cs := state.conn.snap(); cs.Status != ConnConnected {
			t.Fatalf("%s: status = %q, want the session left alone", name, cs.Status)
		}
	}
}
