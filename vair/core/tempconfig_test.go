package core

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"vair/internal/osutil"
)

// Generated engine configs carry proxy credentials, Reality keys and the real
// server address. They must land in the app's own private directory, not in the
// shared system temp dir that os.CreateTemp("") selects.
func TestWriteTempJSONStaysOutOfSystemTemp(t *testing.T) {
	path, err := writeTempJSON(map[string]string{"secret": "value"}, "vairtest")
	if err != nil {
		t.Fatalf("writeTempJSON: %v", err)
	}
	t.Cleanup(func() { os.Remove(path) })

	if dir := filepath.Dir(path); dir != osutil.VolatileDir() {
		t.Errorf("config written to %q, want it under the volatile dir %q", dir, osutil.VolatileDir())
	}

	// Windows reports emulated permission bits, so the mode assertion only means
	// something where the file mode is real.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("config file mode = %04o, want 0600 — it holds credentials", perm)
		}
	}
}
