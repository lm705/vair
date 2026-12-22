package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vair/internal/osutil"
)

// What a crash left of the engines' configurations goes at the next start, with
// the copies earlier versions kept; everything else in those folders stays.
func TestLeftoverEngineConfigsAreRemoved(t *testing.T) {
	old := osutil.SetAppRootForTest(t.TempDir())
	t.Cleanup(func() { osutil.SetAppRootForTest(old) })
	path, err := writeTempJSON(map[string]string{"password": "secret"}, "singbox-tun")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(path, filepath.Clean(osutil.VolatileDir())) {
		t.Skip("the volatile folder is the real one here") // XDG_RUNTIME_DIR
	}
	gone := []string{path, osutil.RuntimePath("last-singbox-tun.json"), osutil.RuntimePath("last-singbox.log"), filepath.Join(osutil.AppDir(), "last-xray-hybrid.json")}
	stay := []string{osutil.RuntimePath("proxy.active"), osutil.RuntimePath("blocked.json"), filepath.Join(osutil.AppDir(), "settings.json")}
	for _, p := range append(gone[1:], stay...) {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	removeLeftoverConfigs()
	for _, p := range gone {
		if osutil.FileExists(p) {
			t.Errorf("%s is still there", filepath.Base(p))
		}
	}
	for _, p := range stay {
		if !osutil.FileExists(p) {
			t.Errorf("%s was deleted", filepath.Base(p))
		}
	}
}

// The report gets the last configuration of each kind, and nothing is written.
func TestEngineConfigsStayInMemory(t *testing.T) {
	old := osutil.SetAppRootForTest(t.TempDir())
	t.Cleanup(func() { osutil.SetAppRootForTest(old) })
	noteEngineConfig("singbox-tun", map[string]int{"n": 1})
	noteEngineConfig("singbox-tun", map[string]int{"n": 2})
	var got string
	for _, c := range lastEngineConfigs() {
		if c.Name == "singbox-tun" {
			got += string(c.JSON)
		}
	}
	if got != `{"n":2}` {
		t.Errorf("remembered %q", got)
	}
	if entries, _ := os.ReadDir(osutil.RuntimeDir()); len(entries) != 0 {
		t.Errorf("%d files in the runtime folder", len(entries))
	}
}
