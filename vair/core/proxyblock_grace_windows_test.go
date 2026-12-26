package core

import (
	"strings"
	"testing"
	"time"

	"vair/helper/wfp"

	"vair/internal/killswitch"
)

// The proxy kill-switch's block is the session's own, like the tunnel's: it
// holds through a switch, lets go twenty seconds after a session nothing took
// over, and goes with the process. It used to be the persistent set with a
// timer of its own — and the timer died with the program, so after a crash the
// machine stayed offline until Vair was started again. Holding traffic after
// Vair is gone is the persistent kill-switch's job, and with it on the proxy
// session still gets the persistent set.
func TestTheProxyBlockIsTheSessionsOwn(t *testing.T) {
	stubWFP(t)
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	state.conn.mu.Lock()
	prevConn := state.conn.state
	state.conn.mu.Unlock()
	var opened []wfp.BlockOptions
	closed := map[int]int{}
	killswitch.ChangeMachineForTest(func(m *killswitch.Machine) {
		m.Open = func(o wfp.BlockOptions) (func(), error) {
			i := len(opened)
			opened = append(opened, o)
			return func() { closed[i]++ }, nil
		}
	})
	var fire func()
	var periods []time.Duration
	killswitch.ChangeMachineForTest(func(m *killswitch.Machine) {
		m.After = func(d time.Duration, f func()) interface{ Stop() bool } {
			periods = append(periods, d)
			fire = f
			return stopper{}
		}
	})
	defer func() {
		killswitch.ReleaseSession()
		killswitch.Release()
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
		state.conn.mu.Lock()
		state.conn.state = prevConn
		state.conn.mu.Unlock()
	}()
	set := func(persistent bool) {
		settingsMu.Lock()
		appSettings.KillSwitch, appSettings.DNSLeakProtection = true, true
		appSettings.KillSwitchPersistent, appSettings.ProxyKillSwitch = persistent, true
		settingsMu.Unlock()
	}
	conn := func(status ConnStatus) {
		state.conn.mu.Lock()
		state.conn.state = ConnState{Status: status, Mode: ModeProxy}
		state.conn.mu.Unlock()
	}

	// Without the persistent kill-switch: a session block with no tunnel in it,
	// and nothing persistent that could outlive a crash.
	set(false)
	conn(ConnConnected)
	engageProxyKillSwitch()
	if len(opened) != 1 || opened[0].Tunnel != 0 || opened[0].Starting || !killswitch.SessionHeld() {
		t.Fatalf("the proxy session's block did not go up as the session's own: %+v", opened)
	}
	if killswitch.Held() {
		t.Fatal("the persistent set went up for a proxy session without the persistent kill-switch — it outlives a crash")
	}
	if c := leakClaimOf(nil, ModeProxy); !c.Traffic {
		t.Error("the leak check does not test the proxy session's block")
	}

	// Lost and not taken over: down after twenty seconds — and the user is
	// told that it ends by itself.
	conn(ConnIdle)
	killswitch.HandOver()
	if len(periods) != 1 || periods[0] != 20*time.Second || !killswitch.SessionHeld() {
		t.Fatalf("no 20-second hold at the teardown: %v, held %v", periods, killswitch.SessionHeld())
	}
	if m := noTrafficMessage(ModeProxy, trafficHeldNow()); !strings.Contains(m, "20 s") || strings.Contains(m, "disconnect") {
		t.Errorf("a block about to lapse is described as one to release by hand: %q", m)
	}
	fire()
	if killswitch.SessionHeld() || closed[0] != 1 {
		t.Fatal("the block outlived its twenty seconds with no session to take it over")
	}

	// A switch: the next proxy session takes it over in one step, and the old
	// session's timer finds it is out of date.
	conn(ConnConnected)
	engageProxyKillSwitch()
	killswitch.HandOver()
	stale := fire
	engageProxyKillSwitch()
	if closed[1] != 1 || !killswitch.SessionHeld() {
		t.Fatalf("the next session did not take the block over: closed %v", closed)
	}
	stale()
	if !killswitch.SessionHeld() {
		t.Fatal("the old session's timer took down the new session's block")
	}

	// Turned off mid-session: down at once.
	settingsMu.Lock()
	old := appSettings
	appSettings.ProxyKillSwitch = false
	now := appSettings
	settingsMu.Unlock()
	releaseBlockNoLongerWanted(old, now)
	if killswitch.SessionHeld() {
		t.Fatal("the proxy kill-switch was turned off and its block stayed")
	}

	// With the persistent kill-switch: the persistent set, which stays.
	set(true)
	n := len(opened)
	engageProxyKillSwitch()
	if len(opened) != n {
		t.Fatal("a session block went up where the persistent kill-switch asks for the persistent set")
	}
	if !killswitch.Held() {
		t.Fatal("the persistent set did not go up")
	}
	if m := noTrafficMessage(ModeProxy, trafficHeldNow()); !strings.Contains(m, "disconnect to release it") {
		t.Errorf("a block that stays is described as one that lapses: %q", m)
	}
}

type stopper struct{}

func (stopper) Stop() bool { return true }
