package core

import "testing"

// A failed attempt is normally the configuration's, and AUTO writes it where
// the ranking can see it. The exception is a failure that is ours: a session
// that came up and carried nothing while our own firewall block was standing
// says nothing about the server — the probe may never have left the machine.
//
// The note is per-attempt, which is the part worth pinning: one candidate's
// excuse must not carry over to the next one in the sweep.
func TestTheBlameForOurOwnBlockDoesNotCarryToTheNextCandidate(t *testing.T) {
	t.Cleanup(clearFailureBlame)

	clearFailureBlame()
	if failureWasOurs() {
		t.Fatal("a cleared attempt starts out blamed on us")
	}

	// One candidate fails under our block: not the config's fault.
	noteFailureWasOurs()
	if !failureWasOurs() {
		t.Error("the note was left and not read back — AUTO would charge the configuration for our block")
	}

	// The next attempt starts clean, and its ordinary failure is its own.
	clearFailureBlame()
	if failureWasOurs() {
		t.Error("the note survived into the next candidate, which would excuse a server that really is broken")
	}
}

// A connect from the AUTO panel takes AUTO's mode — the one set in the same
// window as the click. It used to take the proxy/tun pill from the MAIN
// window, so a panel that said TUN brought servers up in proxy.
func TestTheAutoPanelConnectsInAutosMode(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	})
	set := func(auto, pill, last string) {
		settingsMu.Lock()
		appSettings.AutoMode, appSettings.SelectedMode, appSettings.LastConnectedMode = auto, pill, last
		settingsMu.Unlock()
	}

	// An explicit AUTO mode wins over everything else on screen.
	set("tun", "proxy", "proxy")
	if got := resolveAutoMode(appSettings.AutoMode, appSettings.SelectedMode, appSettings.LastConnectedMode); got != ModeTUN {
		t.Errorf("AUTO set to TUN resolves to %q", got)
	}
	// "Follow the main window" reads the pill…
	set("", "tun", "proxy")
	if got := resolveAutoMode(appSettings.AutoMode, appSettings.SelectedMode, appSettings.LastConnectedMode); got != ModeTUN {
		t.Errorf("following the pill resolves to %q", got)
	}
	// …and only then the mode of the last session, for a profile that predates
	// the pill being written down.
	set("", "", "tun")
	if got := resolveAutoMode(appSettings.AutoMode, appSettings.SelectedMode, appSettings.LastConnectedMode); got != ModeTUN {
		t.Errorf("falling back to the last session resolves to %q", got)
	}
	set("", "", "")
	if got := resolveAutoMode(appSettings.AutoMode, appSettings.SelectedMode, appSettings.LastConnectedMode); got != ModeProxy {
		t.Errorf("with nothing chosen anywhere, %q rather than proxy", got)
	}
}
