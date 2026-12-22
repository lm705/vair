package core

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The whole data tree must sit under the test override, on every platform. This
// is the guard TestMain relies on: if appRootDir ever wins over the override,
// a test run starts writing to the developer's real profile.
func TestTabsDirHonoursTestOverride(t *testing.T) {
	if !strings.HasPrefix(dataDirPath(), tabsDir()) {
		t.Fatalf("dataDirPath %q is not under tabsDir %q", dataDirPath(), tabsDir())
	}
	if !strings.HasPrefix(runtimeDirPath(), tabsDir()) {
		t.Fatalf("runtimeDirPath %q is not under tabsDir %q", runtimeDirPath(), tabsDir())
	}
	if !filepath.IsAbs(tabsDir()) {
		t.Fatalf("tabsDir %q is relative — the old %q fallback is back", tabsDir(), ".")
	}
}

// appRootDir must never return a relative path, whatever the environment looks
// like. It used to return "." when its two env vars were empty, which put the
// config DB in the process's working directory.
func TestAppRootDirIsAlwaysAbsolute(t *testing.T) {
	saved := map[string]string{}
	for _, k := range []string{"LOCALAPPDATA", "APPDATA", "XDG_DATA_HOME"} {
		saved[k] = os.Getenv(k)
		os.Setenv(k, "")
	}
	t.Cleanup(func() {
		for k, v := range saved {
			os.Setenv(k, v)
		}
	})

	got := appRootDir()
	if !filepath.IsAbs(got) {
		t.Fatalf("appRootDir() = %q with every env var empty; want an absolute path", got)
	}
}

// Generated engine configs carry proxy credentials, Reality keys and the real
// server address. They must land in the app's own private directory, not in the
// shared system temp dir that os.CreateTemp("") selects.
func TestWriteTempJSONStaysOutOfSystemTemp(t *testing.T) {
	path, err := writeTempJSON(map[string]string{"secret": "value"}, "vairtest")
	if err != nil {
		t.Fatalf("writeTempJSON: %v", err)
	}
	t.Cleanup(func() { os.Remove(path) })

	if dir := filepath.Dir(path); dir != volatileDirPath() {
		t.Errorf("config written to %q, want it under the volatile dir %q", dir, volatileDirPath())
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
