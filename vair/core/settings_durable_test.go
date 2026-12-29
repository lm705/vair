package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vair/internal/osutil"
)

// isolateSettings points the data folder at a fresh temp dir for one test and
// puts the in-memory settings back afterwards — loadSettings replaces the
// whole struct, and a value left behind here would decide what later tests
// in the package build.
func isolateSettings(t *testing.T) {
	t.Helper()
	old := osutil.AppDir()
	osutil.SetAppRootForTest(t.TempDir())
	settingsMu.RLock()
	prev := appSettings
	settingsMu.RUnlock()
	t.Cleanup(func() {
		osutil.SetAppRootForTest(old)
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	})
	// A running program's settings are at the current revision — loadSettings
	// put them there — so what these tests save is not an old file that the
	// next load would migrate and rewrite.
	settingsMu.Lock()
	appSettings.SettingsRev = settingsRev
	settingsMu.Unlock()
}

func setPortAndMode(port int, mode string) {
	settingsMu.Lock()
	appSettings.HttpPort = port
	appSettings.RoutingMode = mode
	settingsMu.Unlock()
}

func portAndMode() (int, string) {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.HttpPort, appSettings.RoutingMode
}

// A save leaves exactly one file behind: the settings. No temporary file is
// left next to it, and what is there reads back.
func TestSaveSettingsLeavesNoTemporaryFile(t *testing.T) {
	isolateSettings(t)
	setPortAndMode(14321, "only_selected")
	saveSettings()

	entries, err := os.ReadDir(filepath.Dir(settingsFile.path()))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Errorf("a temporary file was left behind: %s", e.Name())
		}
	}
	setPortAndMode(0, "")
	loadSettings()
	if p, m := portAndMode(); p != 14321 || m != "only_selected" {
		t.Errorf("read back port %d mode %q, want 14321 only_selected", p, m)
	}
}

// The failure this all exists for: a settings.json cut short — to nothing, or
// halfway — by a process that ended while writing it. The next start takes
// the copy from the last start that read cleanly, puts it back in place and
// keeps the damaged file aside.
func TestSettingsComeBackFromTheBackupAfterATornWrite(t *testing.T) {
	for _, torn := range []struct {
		name string
		cut  func([]byte) []byte
	}{
		{"empty", func([]byte) []byte { return nil }},
		{"half", func(b []byte) []byte { return b[:len(b)/2] }},
	} {
		t.Run(torn.name, func(t *testing.T) {
			isolateSettings(t)
			setPortAndMode(14321, "only_selected")
			saveSettings()
			loadSettings() // a clean start: this is what takes the backup

			good, err := os.ReadFile(settingsFile.path())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(settingsFile.path(), torn.cut(good), 0o600); err != nil {
				t.Fatal(err)
			}

			setPortAndMode(0, "")
			loadSettings()
			if p, m := portAndMode(); p != 14321 || m != "only_selected" {
				t.Fatalf("after a %s file: port %d mode %q, want the backup's 14321 only_selected", torn.name, p, m)
			}
			repaired, err := os.ReadFile(settingsFile.path())
			if err != nil {
				t.Fatalf("settings.json was not put back: %v", err)
			}
			if _, err := decodeSettings(repaired); err != nil {
				t.Errorf("settings.json put back but unreadable: %v", err)
			}
			if _, err := os.Stat(settingsFile.path() + ".broken"); err != nil {
				t.Errorf("the damaged file was not kept aside: %v", err)
			}
		})
	}
}

// A save that comes while the file is being read waits for the reading to end,
// and writes what was read rather than the defaults.
func TestASaveWaitsForTheSettingsToBeRead(t *testing.T) {
	isolateSettings(t)
	setPortAndMode(14321, "only_selected")
	saveSettings()
	loadSettings() // takes the backup
	if err := os.WriteFile(settingsFile.path(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	setPortAndMode(0, "")
	saved := make(chan struct{})
	go func() {
		defer close(saved)
		time.Sleep(50 * time.Millisecond) // between the first try and the second
		saveSettings()
	}()
	loadSettings()
	<-saved
	if p, m := portAndMode(); p != 14321 || m != "only_selected" {
		t.Errorf("port %d mode %q, want the backup's 14321 only_selected", p, m)
	}
	data, err := os.ReadFile(settingsFile.path())
	if err != nil {
		t.Fatal(err)
	}
	if s, err := decodeSettings(data); err != nil || s.HttpPort != 14321 {
		t.Errorf("on disk: port %d, %v", s.HttpPort, err)
	}
}

// With no backup to go back to, the program runs on defaults — but the file
// it could not read is moved out of the way, not written over by the first
// save, so whatever was in it can still be recovered by hand.
func TestUnreadableSettingsAreKeptWhenThereIsNoBackup(t *testing.T) {
	isolateSettings(t)
	garbage := []byte(`{"http_port": 14321, "routing_mode": "only_sel`)
	if err := os.WriteFile(settingsFile.path(), garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	setPortAndMode(0, "")
	loadSettings()

	if p, m := portAndMode(); p != 0 || m != "" {
		t.Errorf("a half-decoded file was applied: port %d mode %q — want nothing from it", p, m)
	}
	kept, err := os.ReadFile(settingsFile.path() + ".broken")
	if err != nil {
		t.Fatalf("the unreadable file is gone: %v", err)
	}
	if string(kept) != string(garbage) {
		t.Errorf("kept %q, want the original bytes", kept)
	}
	saveSettings()
	if again, _ := os.ReadFile(settingsFile.path() + ".broken"); string(again) != string(garbage) {
		t.Errorf("a save touched the kept copy")
	}
}

// An ordinary start writes nothing: the backup is only rewritten when the
// settings actually changed since it was taken.
func TestBackupIsNotRewrittenWhenNothingChanged(t *testing.T) {
	isolateSettings(t)
	setPortAndMode(14321, "only_selected")
	saveSettings()
	loadSettings()
	bak := settingsFile.path() + ".bak"
	first, err := os.Stat(bak)
	if err != nil {
		t.Fatalf("no backup after a clean start: %v", err)
	}
	if err := os.Chtimes(bak, first.ModTime().Add(-3600e9), first.ModTime().Add(-3600e9)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(bak)
	loadSettings()
	after, _ := os.Stat(bak)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("the backup was rewritten on a start with nothing new in it")
	}
}
