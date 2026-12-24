package core

import (
	"os"
	"path/filepath"
	"testing"

	"vair/internal/osutil"

	"vair/internal/killswitch"
)

// The persistent block is Windows-only, and so is this half of
// TestWhatAStartBringsBack: a standing block must not make a start connect on
// its own, and with restoring on it is what makes bringing the tunnel back worth
// doing.
func TestAStandingBlockAndTheStart(t *testing.T) {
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
	set("vless://a@example.org:443", true, false, false)
	dir := t.TempDir()
	oldRoot := osutil.SetAppRootForTest(dir)
	t.Cleanup(func() { osutil.SetAppRootForTest(oldRoot) })
	// A block from the last run, written the way the release path reads it.
	if err := os.WriteFile(filepath.Join(osutil.DataDir(), "killswitch.json"), []byte(`{"previous":{"Public":"Allow"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !killswitch.Held() {
		t.Fatal("the marker was written and not seen")
	}
	if restoreWanted() {
		t.Error("a standing block made the start connect on its own")
	}
	// And with the setting on, the same block is what makes restoring worth
	// doing: the tunnel comes back under it, unprotected by nothing in between.
	set("vless://a@example.org:443", true, true, false)
	if !restoreWanted() {
		t.Error("a start under a standing block does not bring the tunnel back")
	}
}
