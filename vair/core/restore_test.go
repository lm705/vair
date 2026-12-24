package core

import "testing"

// What a start is allowed to bring back, and what it must not.
//
// The rules are worth pinning because two of them are safety decisions rather
// than conveniences: a firewall block that holds after the tunnel is gone must
// not be lifted by the very start that is about to put the tunnel back, and it
// must not be held by a start that is not.
func TestWhatAStartBringsBack(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	})
	set := func(raw string, active, want, auto bool) {
		settingsMu.Lock()
		appSettings.LastConnectedRaw = raw
		appSettings.LastSessionActive = active
		appSettings.ReconnectOnStart = want
		appSettings.AutoConnect = auto
		settingsMu.Unlock()
	}

	// Nothing was connected: nothing to bring back, whatever the setting says.
	set("", false, true, false)
	if restoreWanted() {
		t.Error("a start with no previous session wants to restore one")
	}
	// Something was connected and the user asked for it back.
	set("vless://a@example.org:443", true, true, false)
	if !restoreWanted() {
		t.Error("a start does not restore the session the user asked to keep")
	}
	// The user disconnected before closing: that is an answer, and it stands.
	set("vless://a@example.org:443", false, true, false)
	if restoreWanted() {
		t.Error("a start restores a connection the user had already ended")
	}
	// Auto-connect is on: it makes its own, better choice — the fastest working
	// server rather than the last one used.
	set("vless://a@example.org:443", true, true, true)
	if restoreWanted() {
		t.Error("a start restores the last server while auto-connect is on")
	}
	// The setting is off: nothing is restored, and a standing block does not
	// change that. It used to — the machine has no network, so bring the tunnel
	// back — and the user found their traffic going out at a start they had
	// switched restoring off for. The block stays; ending it is their call.
	set("vless://a@example.org:443", true, false, false)
	if restoreWanted() {
		t.Error("a start restores a session nobody asked it to")
	}
}
