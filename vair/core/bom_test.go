package core

import (
	"encoding/json"
	"os"
	"testing"

	"vair/internal/osutil"
)

// A byte-order mark at the front of settings.json used to cost the user every
// setting they had: encoding/json calls it a syntax error at byte zero,
// loadSettings fell back to the defaults without a word, and the next change
// wrote those defaults over the file. Windows tools put that mark there without
// being asked — PowerShell 5.1's Set-Content -Encoding utf8 is how this was
// found — so the file is not damaged in any way the user can see.
func TestSettingsSurviveAByteOrderMark(t *testing.T) {
	// TestMain already points the whole tree at a temp folder; this narrows it
	// to one test's own so the file written here is nobody else's.
	old := osutil.AppDir()
	osutil.SetAppRootForTest(t.TempDir())
	// And the settings themselves go back afterwards. loadSettings replaces the
	// whole struct, so a routing mode left behind here decides what every later
	// test in the package builds — which is exactly how this was found.
	settingsMu.RLock()
	prev := appSettings
	settingsMu.RUnlock()
	t.Cleanup(func() {
		osutil.SetAppRootForTest(old)
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	})

	settingsMu.Lock()
	appSettings.HttpPort = 14321
	appSettings.RoutingMode = "only_selected"
	settingsMu.Unlock()
	saveSettings()

	// The same file, re-saved by an editor that adds the mark.
	body, err := os.ReadFile(settingsFile.path())
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if err := os.WriteFile(settingsFile.path(), append([]byte{0xEF, 0xBB, 0xBF}, body...), 0o600); err != nil {
		t.Fatalf("write with BOM: %v", err)
	}

	settingsMu.Lock()
	appSettings.HttpPort = 0
	appSettings.RoutingMode = ""
	settingsMu.Unlock()
	loadSettings()

	settingsMu.RLock()
	port, mode := appSettings.HttpPort, appSettings.RoutingMode
	settingsMu.RUnlock()
	if port != 14321 || mode != "only_selected" {
		t.Errorf("settings after a BOM = port %d, mode %q; want them read back unchanged", port, mode)
	}
}

// The other two readers of a file a person can edit or mail around.
func TestTrimBOMLeavesEverythingElseAlone(t *testing.T) {
	doc := []byte(`{"version":1}`)
	if got := trimBOM(append([]byte{0xEF, 0xBB, 0xBF}, doc...)); string(got) != string(doc) {
		t.Errorf("with a mark = %q, want it gone", got)
	}
	if got := trimBOM(doc); string(got) != string(doc) {
		t.Errorf("without a mark = %q, want it untouched", got)
	}
	if got := trimBOM(nil); len(got) != 0 {
		t.Errorf("empty = %q", got)
	}
	// A mark anywhere but the front is content, not an encoding hint.
	mid := []byte("{\"a\":\"\xEF\xBB\xBF\"}")
	if got := trimBOM(mid); string(got) != string(mid) {
		t.Errorf("mark inside a string = %q, want it kept", got)
	}
	var v map[string]int
	if err := json.Unmarshal(trimBOM(append([]byte{0xEF, 0xBB, 0xBF}, doc...)), &v); err != nil {
		t.Errorf("parse after trimming: %v", err)
	}
}
