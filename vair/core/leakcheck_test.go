package core

import (
	"testing"

	"vair/internal/killswitch"
	"vair/internal/leakcheck"
)

// The check runs where something claims to hold traffic in, and nowhere else:
// a proxy session without its kill-switch never promised to stop other
// programs, and a "leak" there would be a false alarm about a promise nobody
// made.
func TestTheLeakCheckRunsWhereSomethingClaimsToHoldTraffic(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
		killswitch.SetStrayForTest(false)
	}()

	set := func(ks bool) {
		settingsMu.Lock()
		appSettings.KillSwitch = ks
		appSettings.DNSLeakProtection = ks
		settingsMu.Unlock()
	}
	set(true)
	if !leakCheckApplies(ModeTUN) {
		t.Error("TUN with its kill-switch is a claim and was not checked")
	}
	if leakCheckApplies(ModeProxy) {
		t.Error("a proxy without its block was checked — it never claimed to hold anything")
	}
	set(false)
	if leakCheckApplies(ModeTUN) {
		t.Error("TUN without leak protection was checked — it sends names outside by design")
	}
	// Leak protection without the kill-switch claims DNS, and DNS alone.
	settingsMu.Lock()
	appSettings.DNSLeakProtection = true
	settingsMu.Unlock()
	if c := leakClaimOf(nil, ModeTUN); !c.DNS || c.Traffic {
		t.Errorf("TUN with leak protection and no kill-switch claims %+v, want DNS only", c)
	}
	set(false)
	killswitch.SetStrayForTest(true) // a block of ours is standing
	if !leakCheckApplies(ModeProxy) || !leakCheckApplies(ModeTUN) {
		t.Error("with our block standing every mode claims to hold traffic in")
	}
}

// The panel shows the verdict of the session that is running, and nothing when
// none is — an old answer about a session that is gone is not a fact.
func TestTheSessionPanelShowsTheRunningSessionsVerdict(t *testing.T) {
	leakState.Lock()
	prev := leakState.last
	leakState.last = leakcheck.Result{}
	leakState.Unlock()
	defer func() {
		leakState.Lock()
		leakState.last = prev
		leakState.Unlock()
	}()

	if got := leakRowIfLive(true).Value; got != leakcheck.NotRun {
		t.Errorf("before any check: %q, want %q", got, leakcheck.NotRun)
	}
	setLeakResult(leakcheck.Result{Verdict: leakcheck.Passed})
	if got := leakRowIfLive(true).Value; got != leakcheck.Passed {
		t.Errorf("after a check: %q", got)
	}
	if got := leakRowIfLive(false).Value; got != "not connected" {
		t.Errorf("with nothing connected: %q — an old verdict repeated", got)
	}
}

// "Does not apply" says why, and the why depends on the mode: a TUN session
// without its kill-switch used to be told about proxy mode.
func TestTheLeakCheckSaysWhyItDoesNotApply(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	appSettings.KillSwitch, appSettings.KillSwitchPersistent, appSettings.ProxyKillSwitch = false, false, false
	appSettings.DNSLeakProtection = false
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
		setLeakResult(leakcheck.Result{})
	}()
	if killswitch.Standing() {
		t.Skip("a block is standing on this machine; the check would apply")
	}
	for mode, want := range map[ConnMode]string{ModeTUN: leakWhyTUN, ModeProxy: leakWhyProxy} {
		runLeakCheckAfterConnect(state.conn, nil, mode)
		row := leakRowIfLive(true)
		if row.Value != leakcheck.NotApply || row.Note != want {
			t.Errorf("%s: %q / %q, want %q / %q", mode, row.Value, row.Note, leakcheck.NotApply, want)
		}
	}
	// Every other verdict has its own line too.
	for _, v := range []string{leakcheck.NotRun, leakcheck.Passed, leakcheck.Found, leakcheck.Cannot, leakcheck.NoProbe} {
		if leakcheck.NoteOf(leakcheck.Result{Verdict: v}) == "" {
			t.Errorf("verdict %q has no note for the panel", v)
		}
	}
}

// A check that a later one has superseded drops its answer: the kill-switch
// switched on started a probe, switched off it read "does not apply", and the
// first probe came back and wrote "passed" over that.
func TestASupersededLeakCheckDropsItsAnswer(t *testing.T) {
	leakState.Lock()
	prev := leakState.last
	leakState.Unlock()
	defer func() {
		leakState.Lock()
		leakState.last = prev
		leakState.Unlock()
	}()
	first := newLeakRun()
	second := newLeakRun()
	if !setLeakResultOf(second, leakcheck.Result{Verdict: leakcheck.NotApply}) {
		t.Fatal("the latest check could not record its answer")
	}
	if setLeakResultOf(first, leakcheck.Result{Verdict: leakcheck.Passed}) {
		t.Error("a superseded check recorded its answer")
	}
	if got := lastLeakResult().Verdict; got != leakcheck.NotApply {
		t.Errorf("verdict %q, want the latest check's %q", got, leakcheck.NotApply)
	}
}
