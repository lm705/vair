package core

import (
	"errors"
	"fmt"
	"runtime/debug"
	"time"
	"vair/internal/killswitch"
	"vair/internal/logbuf"
)

// The end of a connection: the user's, a switch's, a failure's.

// stopConnection ends whatever is up or coming up, for good.
func stopConnection(why string) {
	noteUserConnAction()
	state.conn.actionMu.Lock()
	defer state.conn.actionMu.Unlock()
	endConnection(why)
}

// endConnection is a disconnect: nothing follows it, so the block has nobody to
// be handed to. why goes into the log of sessions. The caller holds actionMu.
func endConnection(why string) {
	noteSessionEndReason(why)
	stopConnectionLocked(state.conn, false, true)
	noteSessionEndReason("") // of a session there was not
	killswitch.ReleaseSession()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: state.conn.snap()})
	// A verbose connection can churn a lot of transient heap (log lines, JSON
	// batches). Go won't hand that back to the OS for ~5 min on its own, which
	// is why RSS stayed elevated after disconnect. Force it back now.
	debug.FreeOSMemory()
}

// stopConnectionLocked tears the connection down. The caller holds actionMu.
//
// keepProxy is for a proxy connection about to follow this one: the system
// proxy stays set, so programs get a refused connection for a moment instead of
// a direct one. Everyone else has it put back as it was.
//
// sweepGhosts also collects adapters left by earlier crashes. Not for a teardown
// that makes room for the next connection: wintun takes this session's adapter
// away by itself, and the sweep would race the connect right behind it.
func stopConnectionLocked(cm *connManager, keepProxy, sweepGhosts bool) {
	if !keepProxy {
		// Whatever the state says: an attempt that failed leaves no mode in it,
		// and the setting may still be the one of the session before it.
		defer dropSystemProxy()
	}
	cm.mu.Lock()
	if cm.state.Status == ConnIdle {
		cm.mu.Unlock()
		return
	}
	// Every teardown passes through here, which makes it the one place that can
	// close the session log's row. What ended it came from the caller (see
	// noteSessionEndReason); everything else is on the state about to be cleared.
	noteSessionEnded(cm.state, cm.counter)
	was, parts := cm.state, cm.sessionParts
	cm.state.Status = ConnDisconnecting
	cm.sessionParts = sessionParts{}
	cm.mu.Unlock()

	// The bytes the 30-second ticker has not folded into the lifetime total yet.
	// Not with statistics off: that switch means the total does not grow.
	if parts.counter != nil && statsEnabled() {
		persistCounterDelta(parts.counter)
		state.broadcast(SSEEvent{Type: "stats_update", Payload: statsSnapshot(nil)})
	}

	// Without the lock: this takes seconds.
	parts.stop()

	// The tunnel's block is handed to whatever comes next rather than taken
	// down: most teardowns are a switch — the user picking another server, AUTO
	// moving on, a failed candidate making room for the next — and between the
	// old engine dying and the new one up, the machine had no tunnel and no
	// block, so for those seconds everything went out with its own address. A
	// new TUN session takes the block over; nothing coming back within the
	// grace period takes it down (see killswitch.HandOver). The user's own
	// disconnect takes it down at once — endConnection.
	killswitch.HandOver()

	if was.HTTPPort > 0 {
		// The next session listens on the same port: give this one's listener a
		// moment to let go of it.
		for end := time.Now().Add(400 * time.Millisecond); !portFree(was.HTTPPort) && time.Now().Before(end); {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if was.Mode == ModeTUN {
		// The engine is gone, and with it the log that would have ended each
		// of its connections' rows.
		endTunConns()
		// The inbound door for the engine closes with the session. It names the
		// adapter this session had, and the next one gets a rule of its own.
		// Not while Windows is ending the session: it is a PowerShell run, and a
		// new process then can hang — and the restart with it. The next start
		// removes the rule anyway (core.Init).
		if !sessionEnding.Load() {
			removeEngineFirewallRule()
		}
	}
	if was.Mode == ModeTUN && sweepGhosts {
		// Off the disconnect path: this is half a second of PowerShell, and the
		// user is waiting for a button. The engine has already been killed and
		// wintun removes the adapter when its handle closes, so this is a sweep
		// for ghosts rather than the teardown itself.
		//
		// Serialised with tunReapMu, because the sweep matches vair-* and a new
		// tunnel would match it too: a connect takes the same lock before it
		// starts an engine, so the sweep can never run beside a live adapter.
		setLiveTUNIface("") // this session's adapter is a ghost now, sweep it too
		go func() {
			tunReapMu.Lock()
			removeTUNAdapter()
			tunReapDone++
			tunReapMu.Unlock()
			// This session's adapter leaves its record too; a moment
			// later, for the device to be gone.
			removeHiddenTUNAdapters(2 * time.Second)
		}()
	}

	cm.mu.Lock()
	cm.state, cm.startedWith = ConnState{Status: ConnIdle}, nil
	cm.mu.Unlock()
}

// setConnError puts the reason nothing is connected on the connection bar.
func setConnError(cm *connManager, entry *ConfigEntry, tab, msg string) {
	// Engine output arrives with its terminal colours: "ESC[31mFATAL ESC[0m…"
	// is what the connection bar showed.
	msg = logbuf.StripANSI(msg)
	name := entry.Name
	if name == "" {
		name = fmt.Sprintf("#%d", entry.Index)
	}
	cm.mu.Lock()
	cm.state = ConnState{Status: ConnError, EntryName: name, ErrMsg: msg, ConnTab: tab, ConnRaw: entry.Raw}
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	vlog("error", "connect %s: %s", name, msg)
}

// connectionLost tears down a connection that is up on paper but is not
// carrying traffic, and leaves the reason where the user will see it, with a
// word about the block when that still holds traffic in (heldNote).
//
// ours says whether the connection up now is still the one the caller means. It
// is asked here, under cm.mu and with every other connect and disconnect kept
// out: what the caller saw may have been replaced while it waited its turn, and
// the news of a dead session must not end the one that followed it.
//
// The teardown, rather than only a warning, is the honest end of the two
// possibilities. In TUN mode a tunnel that has stopped passing traffic has also
// taken the machine's networking with it, and removing it is what gives the user
// their connection back; in proxy mode it is a listener that answers and then
// fails every request. Either way "connected" was the wrong thing to be showing.
func connectionLost(reason string, ours func(cm *connManager) bool) {
	cm := state.conn
	// A connect still checking this session holds the lock until its check
	// gives up, which without an engine takes it a quarter of a minute.
	cm.mu.Lock()
	if cm.endCheck != nil && cm.state.Status == ConnConnected && ours(cm) {
		cm.endCheck(errors.New(reason))
	}
	cm.mu.Unlock()
	cm.actionMu.Lock()
	defer cm.actionMu.Unlock()

	cm.mu.Lock()
	live := cm.state.Status == ConnConnected && ours(cm)
	name, entryRaw, connTab := cm.state.EntryName, cm.state.ConnRaw, cm.state.ConnTab
	cm.mu.Unlock()
	if !live {
		return // already torn down, or never up
	}

	vlog("error", "connection lost: %s", reason)
	noteSessionEndReason(reason)
	stopConnectionLocked(cm, false, true)
	e, tab, ok := memEntryByRaw(connTab, entryRaw)
	if !ok { // a refresh of the source dropped the row
		e, tab = entryOf(EntryData{Index: -1, Name: name, Raw: entryRaw}), connTab
	}
	setConnError(cm, e, tab, reason+heldNote(trafficHeldNow()))
}

// sameSession is connectionLost's ours for a caller that knows the connection by
// its state.
func sameSession(cs ConnState) func(*connManager) bool {
	return func(cm *connManager) bool { return cm.state.Session == cs.Session }
}
