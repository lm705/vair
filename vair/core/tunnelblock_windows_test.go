package core

import (
	"testing"
	"time"

	"vair/internal/enginecfg"
)

// The block lives exactly as long as the session: up when the tunnel comes up
// with the kill-switch on, down when it goes, and never two of them with a gap
// between.
func TestTheTunnelBlockLivesAsLongAsTheSession(t *testing.T) {
	stubWFP(t) // ksBlockOptions: "vair-N" → tunnel N
	settingsMu.Lock()
	prev := appSettings
	appSettings.KillSwitch, appSettings.DNSLeakProtection, appSettings.IPv6Mode = true, true, enginecfg.IPv6Direct
	settingsMu.Unlock()
	oo := wfpOpenTunnelBlock
	t.Cleanup(func() {
		releaseTunnelBlock()
		wfpOpenTunnelBlock = oo
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	})

	var opened []blockOptions
	closed := map[int]int{}
	wfpOpenTunnelBlock = func(o blockOptions) (func(), error) {
		n := len(opened)
		opened = append(opened, o)
		return func() { closed[n]++ }, nil
	}

	engageTunnelBlock("vair-7")
	if len(opened) != 1 || opened[0].Tunnel != 7 || !opened[0].V6Around || !tunnelBlockHeld() {
		t.Fatalf("not put up for the tunnel: %+v", opened)
	}
	engageTunnelBlock("vair-9")
	if len(opened) != 2 || closed[0] != 1 || closed[1] != 0 {
		t.Fatalf("a second block did not replace the first cleanly: opened %d, closed %v", len(opened), closed)
	}
	releaseTunnelBlock()
	releaseTunnelBlock()
	if closed[1] != 1 || tunnelBlockHeld() {
		t.Fatalf("the teardown did not take it down exactly once: %v", closed)
	}

	// A switch into a session without the kill-switch: the block handed over
	// lets only the old tunnel through, so it goes at once instead of starving
	// the new one for its grace period.
	engageTunnelBlock("vair-10")
	handOverTunnelBlock()
	settingsMu.Lock()
	appSettings.KillSwitch = false
	settingsMu.Unlock()
	engageTunnelBlock("vair-11")
	if len(opened) != 3 || tunnelBlockHeld() || closed[2] != 1 {
		t.Errorf("with the kill-switch off: opened %d, held %v, closed %v", len(opened), tunnelBlockHeld(), closed)
	}
}

// A switch hands the block to the next tunnel instead of dropping it — the
// seconds between two engines were a window with no tunnel and no block. The
// grace period takes it down when nothing comes next, and the user's
// disconnect takes it down at once.
func TestASwitchHandsTheBlockToTheNextTunnel(t *testing.T) {
	stubWFP(t)
	settingsMu.Lock()
	prev := appSettings
	appSettings.KillSwitch, appSettings.DNSLeakProtection = true, true
	settingsMu.Unlock()
	oo, oa := wfpOpenTunnelBlock, tunnelAfter
	t.Cleanup(func() {
		releaseTunnelBlock()
		wfpOpenTunnelBlock, tunnelAfter = oo, oa
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	})

	closed := map[int]int{}
	n := 0
	wfpOpenTunnelBlock = func(o blockOptions) (func(), error) {
		i := n
		n++
		return func() { closed[i]++ }, nil
	}
	var fire func()
	stopped := 0
	tunnelAfter = func(d time.Duration, f func()) interface{ Stop() bool } {
		fire = f
		return stopFunc(func() bool { stopped++; return true })
	}

	// A switch: the first session ends, the next comes up and takes over.
	engageTunnelBlock("vair-1")
	handOverTunnelBlock()
	if closed[0] != 0 || !tunnelBlockHeld() {
		t.Fatal("the teardown of a switch dropped the block — the window between two engines is open again")
	}
	staleFire := fire
	engageTunnelBlock("vair-2")
	if closed[0] != 1 || stopped == 0 {
		t.Fatalf("the next tunnel did not take the block over: closed %v, timers stopped %d", closed, stopped)
	}
	staleFire() // the old session's timer, had it fired anyway
	if closed[1] != 0 || !tunnelBlockHeld() {
		t.Fatal("a stale grace timer took down the block of the session that replaced it")
	}

	// A switch that leads nowhere: the grace period ends it.
	handOverTunnelBlock()
	fire()
	if closed[1] != 1 || tunnelBlockHeld() {
		t.Fatal("the block outlived its grace period with no tunnel to hold traffic in")
	}

	// The user's disconnect: at once, and the pending timer with it.
	engageTunnelBlock("vair-3")
	handOverTunnelBlock()
	before := stopped
	releaseTunnelBlock()
	if closed[2] != 1 || tunnelBlockHeld() || stopped == before {
		t.Fatal("a disconnect did not take the block down at once")
	}
}

// The block goes up before the engine starts, with no tunnel to let through,
// and the tunnel's replaces it once the adapter is there. A start that fails
// first takes down a block it put up itself, and hands over again one that
// stood before it; with the kill-switch off nothing is put up at all.
func TestTheBlockGoesUpBeforeTheEngine(t *testing.T) {
	stubWFP(t)
	settingsMu.Lock()
	prev := appSettings
	appSettings.KillSwitch, appSettings.DNSLeakProtection, appSettings.IPv6Mode = true, true, enginecfg.IPv6Direct
	settingsMu.Unlock()
	oo, oa := wfpOpenTunnelBlock, tunnelAfter
	t.Cleanup(func() {
		releaseTunnelBlock()
		wfpOpenTunnelBlock, tunnelAfter = oo, oa
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	})
	var opened []blockOptions
	closed := map[int]int{}
	wfpOpenTunnelBlock = func(o blockOptions) (func(), error) {
		i := len(opened)
		opened = append(opened, o)
		return func() { closed[i]++ }, nil
	}
	var fire func()
	tunnelAfter = func(d time.Duration, f func()) interface{ Stop() bool } {
		fire = f
		return stopFunc(func() bool { return true })
	}

	// A start that succeeds: the block first, then the tunnel's in its place.
	engageStartBlock()
	if len(opened) != 1 || opened[0].Tunnel != 0 || !opened[0].V6Around || !tunnelBlockHeld() {
		t.Fatalf("no block before the engine: %+v", opened)
	}
	engageTunnelBlock("vair-5")
	if len(opened) != 2 || opened[1].Tunnel != 5 || closed[0] != 1 || closed[1] != 0 {
		t.Fatalf("the tunnel's block did not replace it: opened %+v, closed %v", opened, closed)
	}
	releaseTunnelBlock()

	// A first start that fails: its own block comes down.
	undo := engageStartBlock()
	undo()
	if closed[2] != 1 || tunnelBlockHeld() {
		t.Fatalf("a failed first start left its block: closed %v", closed)
	}

	// A start that fails after a switch: the block stands for the grace again.
	engageTunnelBlock("vair-6")
	handOverTunnelBlock()
	fire = nil
	undo = engageStartBlock()
	if closed[3] != 1 || !tunnelBlockHeld() {
		t.Fatalf("the block before the engine did not take over the handed-over one: closed %v", closed)
	}
	undo()
	if !tunnelBlockHeld() || fire == nil {
		t.Fatal("a failed start after a switch did not hand the block over again")
	}
	fire()
	if closed[4] != 1 || tunnelBlockHeld() {
		t.Fatal("the grace did not take the block down")
	}

	// The kill-switch off: nothing.
	settingsMu.Lock()
	appSettings.KillSwitch = false
	settingsMu.Unlock()
	n := len(opened)
	engageStartBlock()()
	if len(opened) != n || tunnelBlockHeld() {
		t.Error("a block went up with the kill-switch off")
	}
}

type stopFunc func() bool

func (f stopFunc) Stop() bool { return f() }
