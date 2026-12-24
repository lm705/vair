package core

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func intp(v int) *int { return &v }

func withAutoSettings(t *testing.T, change func(s *AppSettings)) {
	t.Helper()
	settingsMu.Lock()
	prev := appSettings
	change(&appSettings)
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	})
}

// Zero is a value: no wait, no margin. It was never saved, and the defaults
// applied instead.
func TestZeroIsAValueForTheSwitchMargins(t *testing.T) {
	withAutoSettings(t, func(s *AppSettings) {
		s.AutoMinDwellSec, s.AutoSwitchToleranceMs, s.AutoSwitchSpeedPct = intp(0), intp(0), intp(0)
	})
	if autoMinDwell() != 0 || autoSwitchToleranceMs() != 0 || autoSwitchSpeedFactor() != 1 {
		t.Errorf("dwell %v, margin %d ms, factor %v", autoMinDwell(), autoSwitchToleranceMs(), autoSwitchSpeedFactor())
	}
	settingsMu.RLock()
	b, _ := json.Marshal(appSettings)
	settingsMu.RUnlock()
	if !strings.Contains(string(b), `"auto_min_dwell_sec":0`) {
		t.Error("a zero minimum time is not written")
	}
	withAutoSettings(t, func(s *AppSettings) {
		s.AutoMinDwellSec, s.AutoSwitchToleranceMs, s.AutoSwitchSpeedPct = nil, nil, nil
	})
	if autoMinDwell() != 60*time.Second || autoSwitchToleranceMs() != 20 || autoSwitchSpeedFactor() != 1.15 {
		t.Error("unset values do not fall back to the defaults")
	}
}

// The panel's ranges hold for what is saved, typed values included.
func TestAutoNumbersStayInRange(t *testing.T) {
	s := AppSettings{AutoHealthSec: 1000, AutoFailThreshold: 50, AutoMaxLatencyMs: -5, AutoMinDwellSec: intp(99999), AutoSwitchSpeedPct: intp(-1)}
	sanitizeAutoSettings(&s)
	if s.AutoHealthSec != 600 || s.AutoFailThreshold != 10 || s.AutoMaxLatencyMs != 0 || *s.AutoMinDwellSec != 3600 || *s.AutoSwitchSpeedPct != 0 {
		t.Errorf("%d %d %d %d %d", s.AutoHealthSec, s.AutoFailThreshold, s.AutoMaxLatencyMs, *s.AutoMinDwellSec, *s.AutoSwitchSpeedPct)
	}
}

// "Switch now" with nothing to switch to says so and is not kept for later.
func TestSwitchNowWithAnEmptyPoolIsNotKept(t *testing.T) {
	const tab = "auto-empty"
	withScratchTab(t, tab)
	withAutoSettings(t, func(s *AppSettings) { s.AutoConnect, s.AutoTabs = true, []string{tab} })
	autoForce.Store(false)
	if why := AutoSwitch(); why != switchNoCandidates {
		t.Errorf("AutoSwitch = %q", why)
	}
	if autoForce.Load() {
		t.Error("the request stayed armed")
	}
}

// A chain's round trip is not written on its first server's row.
func TestAChainsDelayStaysOffItsFirstServer(t *testing.T) {
	const tab = "auto-chain"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB"))
	_, rawA := rawOf(tab, "AAA")
	_, rawB := rawOf(tab, "BBB")
	state.mu.Lock()
	state.tabEntries[tab][0].Delay, state.tabEntries[tab][0].PingStatus = 88, StatusOK
	state.mu.Unlock()
	autoNoteLivePing(ConnState{ConnTab: tab, ConnRaw: rawA, ChainRaws: []string{rawA, rawB}}, 300*time.Millisecond)
	state.mu.RLock()
	d := state.tabEntries[tab][0].Delay
	state.mu.RUnlock()
	if d != 88 {
		t.Errorf("the first server's delay became %d", d)
	}
}

// A deleted tab leaves the candidate tabs; a pool of tabs that no longer exist
// falls back to the default.
func TestADeletedTabLeavesThePool(t *testing.T) {
	const tab = "auto-del"
	withScratchTab(t, tab)
	withAutoSettings(t, func(s *AppSettings) { s.AutoTabs = []string{tab, "gone-already"} })
	if got := autoPool(); len(got) != 1 || got[0] != tab {
		t.Errorf("pool %v", got)
	}
	DeleteTab(tab)
	settingsMu.RLock()
	left := append([]string(nil), appSettings.AutoTabs...)
	settingsMu.RUnlock()
	if len(left) != 1 || left[0] != "gone-already" {
		t.Errorf("auto tabs after the delete: %v", left)
	}
	if got := autoPool(); len(got) != 1 || got[0] != "main" {
		t.Errorf("pool of deleted tabs: %v, want the default", got)
	}
}

// Switching AUTO off leaves the connection up.
func TestAutoOffKeepsTheConnection(t *testing.T) {
	withAutoSettings(t, func(s *AppSettings) { s.AutoConnect = true })
	cm := state.conn
	cm.mu.Lock()
	prev := cm.state
	cm.state = ConnState{Status: ConnConnected, Mode: ModeProxy, EntryName: "by hand"}
	cm.mu.Unlock()
	t.Cleanup(func() {
		cm.mu.Lock()
		cm.state = prev
		cm.mu.Unlock()
	})
	SetAuto(false)
	if s := cm.snap().Status; s != ConnConnected {
		t.Errorf("status after AUTO off: %s", s)
	}
}
