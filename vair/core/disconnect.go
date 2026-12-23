package core

import (
	"fmt"
	"os"
	"os/exec"
	"runtime/debug"
	"time"
	"vair/internal/killswitch"
	"vair/internal/logbuf"
	"vair/internal/osutil"
	"vair/internal/tunclient"
)

// The end of a connection: the user's, a switch's, a failure's.

func stopConnection() {
	// Hold actionMu so a teardown can't interleave with a connect/failover
	// sequence (which would double-kill / clobber cm fields). See connManager.
	state.conn.actionMu.Lock()
	defer state.conn.actionMu.Unlock()
	stopConnectionLocked(state.conn, false, true)
	// The user said disconnect: nothing is coming next to hand the block to.
	killswitch.ReleaseSession()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: state.conn.snap()})
	// A verbose connection can churn a lot of transient heap (log lines, JSON
	// batches). Go won't hand that back to the OS for ~5 min on its own, which
	// is why RSS stayed elevated after disconnect. Force it back now.
	debug.FreeOSMemory()
}

// stopConnectionLocked tears down the live connection. keepProxy=true is passed
// by the proxy-connect path: it means "we're about to reconnect in proxy mode,
// so leave the Windows system-proxy setting in place". Combined with the
// sysproxy.Set dedup, a same-port proxy→proxy switch then does ZERO WinINET
// work (no unset+reset churn). It also avoids the old brief window where the
// proxy was disabled mid-switch — during which apps would leak direct. Every
// other caller (real disconnect, switch to TUN) passes false so the proxy is
// properly removed.
//
// sweepGhosts asks it to
// also collect leftover TUN adapters from previous crashes; a teardown that is
// only making room for the next connect passes false, because wintun removes
// this session's adapter when the handle closes and the sweep would otherwise
// be a PowerShell launch racing the connect right behind it.
func stopConnectionLocked(cm *connManager, keepProxy, sweepGhosts bool) {
	cm.mu.Lock()
	if cm.state.Status == ConnIdle {
		cm.mu.Unlock()
		return
	}
	// Every teardown passes through here, which makes it the one place that can
	// close the session log's row. What ended it came from the caller (see
	// noteSessionEndReason); everything else is on the state about to be cleared.
	noteSessionEnded(cm.state, cm.counter)
	wasTUN := cm.state.Mode == ModeTUN
	wasProxy := cm.state.Mode == ModeProxy
	prevHTTPPort := cm.state.HTTPPort
	cm.state.Status = ConnDisconnecting

	// Extract process references under lock, then release lock for killing
	mainCmd := cm.cmd
	mainCancel := cm.cancel
	mainTmpCfg := cm.tmpCfg
	tunRemote := cm.tunRemote
	xrayCmd := cm.xrayCmd
	xrayCancel := cm.xrayCancel
	xrayTmpCfg := cm.xrayTmpCfg
	fwdCancel := cm.fwdCancel
	counter := cm.counter

	// Clear references immediately so a concurrent call sees them as nil
	cm.cmd = nil
	cm.cancel = nil
	cm.tmpCfg = ""
	cm.tunRemote = nil
	cm.xrayCmd = nil
	cm.xrayCancel = nil
	cm.xrayTmpCfg = ""
	cm.hopHTTPPort = 0
	cm.fwdCancel = nil
	cm.counter = nil
	cm.mu.Unlock()

	// Stop accepting new proxied connections immediately. In-flight relays
	// drain naturally (their source/dest closes propagate); we don't wait
	// because the xray kill below will close the destinations for them.
	if fwdCancel != nil {
		fwdCancel()
	}

	// Roll any unpersisted bytes from this session into the lifetime
	// total before xray dies. The counter is in-process so its values
	// are available regardless of what xray does. The 30-second ticker
	// has already persisted most of it; this picks up the tail.
	//
	// We skip the fold-in when the user has stats disabled — the toggle
	// semantics are "don't grow the lifetime counter while I'm not
	// watching", and folding in here would silently bump it on every
	// disconnect even with stats off. The session bytes themselves stay
	// in the in-memory counter (which is about to be discarded), so the
	// next session starts from a clean slate either way.
	if counter != nil && statsEnabled() {
		persistCounterDelta(counter)
		state.broadcast(SSEEvent{Type: "stats_update", Payload: statsSnapshot(nil)})
	}

	// === Kill processes WITHOUT holding the lock ===

	// A helper-run tunnel first: it is a request over a socket, not a signal,
	// and the helper does the teardown we cannot (the interface, the routes,
	// the nftables rules). Closing the connection alone would also work — the
	// helper treats a dropped owner as a teardown — but asking lets it report
	// a problem instead of leaving us to guess.
	if tunRemote != nil {
		// With its block kept for the next tunnel, as the Windows block is
		// (killswitch.HandOver below): most teardowns are a switch. A
		// disconnect takes it down right after — stopConnection.
		stop := tunRemote.Stop
		if h, ok := tunRemote.(*tunclient.Client); ok {
			stop = func() error {
				kept, err := h.StopForHandover()
				if kept {
					killswitch.NoteKept()
				}
				return err
			}
		}
		if err := stop(); err != nil {
			vlog("warn", "helper stop: %v", err)
		}
		tunRemote.Close()
	}

	// Cancel contexts first (sends signals)
	if mainCancel != nil {
		mainCancel()
	}
	if xrayCancel != nil {
		xrayCancel()
	}

	// Kill sing-box and xray in parallel.
	killProc := func(cmd *exec.Cmd, done chan<- struct{}) {
		defer close(done)
		osutil.KillTree(cmd)
	}

	mainDone := make(chan struct{})
	xrayDone := make(chan struct{})
	go killProc(mainCmd, mainDone)
	go killProc(xrayCmd, xrayDone)
	<-mainDone
	<-xrayDone

	// The tunnel's block is handed to whatever comes next rather than taken
	// down: most teardowns are a switch — the user picking another server, AUTO
	// moving on, a failed candidate making room for the next — and between the
	// old engine dying and the new one up, the machine had no tunnel and no
	// block, so for those seconds everything went out with its own address. A
	// new TUN session takes the block over; nothing coming back within the
	// grace period takes it down (see killswitch.HandOver). The user's own
	// disconnect takes it down at once — stopConnection.
	killswitch.HandOver()

	// Cleanup temp files
	if mainTmpCfg != "" {
		os.Remove(mainTmpCfg)
	}
	if xrayTmpCfg != "" {
		os.Remove(xrayTmpCfg)
	}

	if wasProxy {
		// Keep the system proxy set when we're switching proxy→proxy (the new
		// connect re-binds the same public port and sysproxy.Set dedups to a
		// no-op). Only actually clear it on a real disconnect / switch to TUN.
		if !keepProxy {
			dropSystemProxy()
		}
		// Still wait for the public port to free so the new forwarder can bind it
		// (exits early via portFree — usually well under the 400ms cap).
		if prevHTTPPort > 0 {
			deadline := time.Now().Add(400 * time.Millisecond)
			for time.Now().Before(deadline) {
				if portFree(prevHTTPPort) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	}
	if wasTUN {
		// The engine is gone, and with it the log that would have ended each
		// of its connections' rows.
		endTunConns()
	}
	if wasTUN && !sessionEnding.Load() {
		// The inbound door for the engine closes with the session. It names the
		// adapter this session had, and the next one gets a rule of its own.
		// Not while Windows is ending the session: it is a PowerShell run, and a
		// new process then can hang — and the restart with it. The next start
		// removes the rule anyway (core.Init).
		removeEngineFirewallRule()
	}
	if wasTUN && sweepGhosts {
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

	// Re-acquire lock to set final state
	cm.mu.Lock()
	cm.state = ConnState{Status: ConnIdle, EntryIndex: -1}
	cm.mu.Unlock()
}

func setConnError(cm *connManager, entry *ConfigEntry, msg string, tab ...string) {
	// Engine output arrives with its terminal colours: "ESC[31mFATAL ESC[0m…"
	// is what the connection bar showed.
	msg = logbuf.StripANSI(msg)
	name := entry.Name
	if name == "" {
		name = fmt.Sprintf("#%d", entry.Index)
	}
	connTab := ""
	if len(tab) > 0 {
		connTab = tab[0]
	}
	cm.mu.Lock()
	cm.state = ConnState{Status: ConnError, EntryIndex: entry.Index, EntryName: name, ErrMsg: msg, ConnTab: connTab, ConnRaw: entry.Raw}
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	vlog("error", "connect %s: %s", name, msg)
}

// connectionLost tears down a connection that is up on paper but is not
// carrying traffic, and leaves the reason where the user will see it.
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
	cm.actionMu.Lock()
	defer cm.actionMu.Unlock()

	cm.mu.Lock()
	live := cm.state.Status == ConnConnected && ours(cm)
	entryRaw := cm.state.ConnRaw
	connTab := cm.state.ConnTab
	cm.mu.Unlock()
	if !live {
		return // already torn down, or never up
	}

	vlog("error", "connection lost: %s", reason)
	noteSessionEndReason(reason)
	stopConnectionLocked(cm, false, true)
	if e, tab, ok := memEntryByRaw(connTab, entryRaw); ok {
		setConnError(cm, e, reason, tab)
	} else {
		state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	}
}

// sameSession is connectionLost's ours for a caller that knows the connection by
// its state.
func sameSession(cs ConnState) func(*connManager) bool {
	return func(cm *connManager) bool { return cm.state.StartedAt.Equal(cs.StartedAt) }
}
