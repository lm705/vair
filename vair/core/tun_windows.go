//go:build windows

package core

import (
	"strings"
	"sync"
	"time"

	"vair/helper/winsys"

	"vair/internal/tunclient"
)

// sweepsOff keeps the tests' teardowns away from the machine they run on: the
// sweeps go by name, and a tunnel that is up there answers to it.
var sweepsOff bool

// removeTUNAdapter reaps leftover TUN adapters by name so they don't linger in
// the system and cause "file already exists" on the next connect.
//
// Windows keeps the adapter registered after the engine that created it dies,
// so a crash leaves one behind and the reconnect fails on a name clash. The
// interface name carries a timestamp, hence the wildcards; xc-tun-* is from the
// 1.10 releases and is swept too, for users upgrading.
func removeTUNAdapter() {
	if sweepsOff || tunclient.Installed() {
		return // the service sweeps after its own engine
	}
	winsys.Reap(liveTUNIface())
}

// sweepGhostTunnelAtStart clears what a run that never got to tear anything
// down left on the machine: an engine still running with nobody driving it, and
// the adapter it made, which still holds the default route.
//
// The teardown path already sweeps adapters, but it only runs when there IS a
// teardown. Kill Vair from Task Manager, lose power, or have the shell die on
// its own, and neither half is cleaned up: the engine goes on running, its
// wintun adapter stays registered with 0.0.0.0/0 pointed into it, and the
// machine has no network at all — nothing forwards those packets any more. The
// user's own account of it was a computer with no internet after a crash and no
// obvious reason for it.
//
// Two things, in this order, because the adapter cannot go while its owner is
// alive: kill the engine, then remove the adapter.
//
// This does not open anything that was closed. A firewall block left standing
// is held by keepBlockAtStart, which has already run by the time this starts;
// what comes back is the ordinary route table of a machine that is not
// connected to anything — which is the true state of it.
func sweepGhostTunnelAtStart() {
	if tunclient.Installed() {
		return // the service sweeps when it starts
	}
	state.mu.RLock()
	engines := []string{state.xrayBin, state.singboxBin}
	state.mu.RUnlock()
	// The lock is taken HERE, on the startup goroutine, and released by the
	// sweep when it finishes. That ordering is the whole point: a connect waits
	// on this same lock before it starts an engine, so from the first moment of
	// the start nothing can bring a tunnel up until the sweep is done with the
	// old one.
	//
	// Taking it in the goroutine instead was tried and is wrong — and visibly
	// so. Restoring the session on start beat the PowerShell launch to it by a
	// few hundred milliseconds, the sweep then found the engine it had just
	// started (same path as the ghost it was looking for) and killed it, and
	// the restored connection died with "the engine stopped".
	//
	// The work itself still runs off this goroutine: when there is an adapter
	// to remove it is half a second of PowerShell, and the window must not
	// wait for it.
	tunReapMu.Lock()
	go func() {
		winsys.GhostSweep(engines)
		tunReapDone++
		tunReapMu.Unlock()
		removeHiddenTUNAdapters(0)
	}()
}

// hiddenRun keeps removals of hidden adapters to one at a time.
var hiddenRun sync.Mutex

// removeHiddenTUNAdapters removes the records the sessions' adapters left
// (see winsys.RemoveHidden) — every session leaves one, a disconnect as much
// as a crash. After the sweep's lock is let go: a few hundred take seconds,
// and a connect must not wait for them. Each removal takes the lock again, and
// a connect names its adapter under it (claimTUNIface), so the removal skips
// the name it picked. The service does this itself.
func removeHiddenTUNAdapters(after time.Duration) {
	if sweepsOff || tunclient.Installed() || !hiddenRun.TryLock() {
		return
	}
	defer hiddenRun.Unlock()
	time.Sleep(after)
	r := winsys.RemoveHidden(winsys.Guard{Lock: &tunReapMu, InUse: func(name string) bool {
		live := liveTUNIface()
		return live != "" && strings.EqualFold(name, live)
	}}, 0)
	if r.Removed > 0 || r.Err != nil {
		vlog("info", "hidden TUN adapters: %d removed, %d left", r.Removed, r.Left)
	}
}
