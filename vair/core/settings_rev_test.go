package core

import (
	"encoding/json"
	"os"
	"testing"

	"vair/internal/osutil"
)

// startFromDefaults puts the in-memory settings where a fresh process has them
// before loadSettings: the revision unset, descriptions at their default.
func startFromDefaults() {
	settingsMu.Lock()
	appSettings.SettingsRev = 0
	appSettings.HideHints = true
	settingsMu.Unlock()
}

func hintsAndRev() (bool, int) {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.HideHints, appSettings.SettingsRev
}

// A file from before revisions — a 2.7.0 test build that stored "shown" —
// comes out with the descriptions hidden and the file stamped. The user then
// turns them back on, and that choice survives every later start.
func TestSettingsRevisionHidesDescriptionsOnce(t *testing.T) {
	isolateSettings(t)
	if err := os.MkdirAll(osutil.DataDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsFile.path(), []byte(`{"hide_hints": false, "http_port": 14321}`), 0o644); err != nil {
		t.Fatal(err)
	}
	startFromDefaults()
	loadSettings()
	if hide, rev := hintsAndRev(); !hide || rev != settingsRev {
		t.Fatalf("after the first start: hide_hints %v, revision %d; want true, %d", hide, rev, settingsRev)
	}
	// Written back, so the next start does not depend on running it again.
	var onDisk map[string]any
	data, _ := os.ReadFile(settingsFile.path())
	if err := json.Unmarshal(data, &onDisk); err != nil {
		t.Fatal(err)
	}
	if onDisk["hide_hints"] != true || onDisk["settings_rev"] != float64(settingsRev) {
		t.Errorf("file after the first start: hide_hints %v, settings_rev %v", onDisk["hide_hints"], onDisk["settings_rev"])
	}
	if p, _ := portAndMode(); p != 14321 {
		t.Errorf("the rest of the file was not kept: port %d", p)
	}

	// Shown again by the user: stays shown.
	settingsMu.Lock()
	appSettings.HideHints = false
	settingsMu.Unlock()
	saveSettings()
	startFromDefaults()
	loadSettings()
	if hide, _ := hintsAndRev(); hide {
		t.Error("descriptions turned back on were hidden again at the next start")
	}
}

// A first start has nothing older to bring up to date: it starts at the
// current revision, so its first save never looks like an old file.
func TestFirstStartIsAtTheCurrentRevision(t *testing.T) {
	isolateSettings(t)
	startFromDefaults()
	loadSettings()
	if hide, rev := hintsAndRev(); !hide || rev != settingsRev {
		t.Errorf("first start: hide_hints %v, revision %d; want true, %d", hide, rev, settingsRev)
	}
}

// An import goes through the same step: a file exported before revisions
// existed cannot bring the descriptions back.
func TestMigrateSettingsLeavesCurrentFilesAlone(t *testing.T) {
	old := AppSettings{HideHints: false}
	if !migrateSettings(&old) || !old.HideHints || old.SettingsRev != settingsRev {
		t.Errorf("old file: changed %v, hide_hints %v, revision %d", true, old.HideHints, old.SettingsRev)
	}
	cur := AppSettings{HideHints: false, SettingsRev: settingsRev}
	if migrateSettings(&cur) || cur.HideHints {
		t.Error("a file at the current revision was changed")
	}
}
