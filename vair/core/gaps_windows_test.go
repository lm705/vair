package core

import (
	"errors"
	"strings"
	"testing"

	"vair/helper/wfp"

	"vair/internal/killswitch"
)

// gapFixture is a session of mode with refuse deciding which blocks Windows refuses,
// and what the user is notified of.
func gapFixture(t *testing.T, mode ConnMode, set func(*AppSettings), refuse func(wfp.BlockOptions) error) (told *[]string) {
	t.Helper()
	stubWFP(t)
	killswitch.ChangeMachineForTest(func(m *killswitch.Machine) {
		m.Open = func(o wfp.BlockOptions) (func(), error) { return func() {}, refuse(o) }
	})
	connectedFixture(t, "vair-7")
	settingsMu.Lock()
	prev := appSettings
	appSettings.KillSwitch, appSettings.DNSLeakProtection = true, true
	appSettings.KillSwitchPersistent, appSettings.ProxyKillSwitch = false, false
	set(&appSettings)
	settingsMu.Unlock()
	cm := state.conn
	cm.mu.Lock()
	cm.state.Mode, cm.startedWith = mode, &sessionFacts{Shared: true}
	cm.mu.Unlock()
	told = &[]string{}
	prevTell := tellGap
	tellGap = func(text string) { *told = append(*told, text) }
	forgetGapsTold()
	t.Cleanup(func() {
		killswitch.ReleaseSession()
		killswitch.Release()
		tellGap = prevTell
		forgetGapsTold()
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
		cm.mu.Lock()
		cm.startedWith = nil
		cm.mu.Unlock()
	})
	return told
}

func gapNames() string {
	var names []string
	for _, g := range state.conn.snap().Gaps {
		names = append(names, g.What+":"+g.Why)
	}
	return strings.Join(names, " ")
}

// A kill-switch whose block is refused: the session goes on, the bar has it for as long
// as it lasts, and the user is notified once.
func TestAKillSwitchThatIsNotUpIsTold(t *testing.T) {
	var err error
	told := gapFixture(t, ModeTUN, func(*AppSettings) {}, func(wfp.BlockOptions) error { return err })
	err = errors.New("refused")
	engageTunnelBlock("vair-7")
	if g := gapNames(); g != "kill_switch:refused" {
		t.Fatalf("missing: %q", g)
	}
	if r := blockRow(); r.Value != "not blocking" || r.Note != "refused" {
		t.Errorf("the panel says %+v", r)
	}
	state.conn.tellGaps()
	state.conn.tellGaps() // the next server
	if len(*told) != 1 || !strings.Contains((*told)[0], "ill-switch") {
		t.Fatalf("notified of: %q", *told)
	}
	// Up after all, and then missing again: that is news.
	err = nil
	engageTunnelBlock("vair-7")
	if g := gapNames(); g != "" {
		t.Errorf("up, and still missing: %q", g)
	}
	state.conn.tellGaps()
	err = errors.New("refused")
	engageTunnelBlock("vair-7")
	state.conn.tellGaps()
	if len(*told) != 2 {
		t.Errorf("notified %d times, want 2", len(*told))
	}
	// Switched off, it is not missing.
	settingsMu.Lock()
	appSettings.KillSwitch = false
	settingsMu.Unlock()
	state.conn.dropGaps(settingsNow())
	if g := gapNames(); g != "" {
		t.Errorf("switched off, and still missing: %q", g)
	}
}

// The proxy kill-switch, and the leak check of a session without the block it was
// promised.
func TestAProxyKillSwitchThatIsNotUpIsTold(t *testing.T) {
	told := gapFixture(t, ModeProxy, func(s *AppSettings) { s.ProxyKillSwitch = true },
		func(wfp.BlockOptions) error { return errors.New("refused") })
	engageProxyKillSwitch()
	if g := gapNames(); !strings.HasPrefix(g, "kill_switch:") || !strings.Contains(g, "refused") {
		t.Fatalf("missing: %q", g)
	}
	if c := leakClaimOf(state.conn, ModeProxy); !c.Traffic {
		t.Error("the leak check does not apply to a kill-switch that is on")
	}
	state.conn.tellGaps()
	if len(*told) != 1 {
		t.Errorf("notified of: %q", *told)
	}
}

// The persistent block standing for this tunnel does what the refused one would; with
// both refused, one mark says it.
func TestThePersistentBlockStandsInForTheTunnels(t *testing.T) {
	gapFixture(t, ModeTUN, func(s *AppSettings) { s.KillSwitchPersistent = true },
		func(wfp.BlockOptions) error { return errors.New("refused") })
	engageTunnelBlock("vair-7")
	engagePersistentKillSwitch("vair-7")
	if g := gapNames(); g != "" || !killswitch.Held() {
		t.Errorf("missing: %q, held %v", g, killswitch.Held())
	}
	killswitch.ChangeMachineForTest(func(m *killswitch.Machine) {
		m.Install = func(wfp.BlockOptions) error { return errors.New("refused as well") }
	})
	engagePersistentKillSwitch("vair-7")
	if g := gapNames(); g != "kill_switch:refused" {
		t.Errorf("both refused: %q", g)
	}
}
