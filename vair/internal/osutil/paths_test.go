package osutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The whole data tree must sit under the test override, on every platform. This
// is the guard core's TestMain relies on: if appRootDir ever wins over the
// override, a test run starts writing to the developer's real profile.
func TestAppDirHonoursTestOverride(t *testing.T) {
	root := filepath.Clean(t.TempDir())
	old := SetAppRootForTest(root)
	defer SetAppRootForTest(old)
	if AppDir() != root {
		t.Fatalf("AppDir %q, want the override %q", AppDir(), root)
	}
	if !strings.HasPrefix(DataDir(), AppDir()) {
		t.Fatalf("DataDir %q is not under AppDir %q", DataDir(), AppDir())
	}
	if !strings.HasPrefix(RuntimeDir(), AppDir()) {
		t.Fatalf("RuntimeDir %q is not under AppDir %q", RuntimeDir(), AppDir())
	}
	if !filepath.IsAbs(AppDir()) {
		t.Fatalf("AppDir %q is relative — the old %q fallback is back", AppDir(), ".")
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

// A relative folder in the environment is no folder at all.
func TestRelativeEnvironmentFoldersAreIgnored(t *testing.T) {
	for _, k := range []string{"LOCALAPPDATA", "APPDATA", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"} {
		t.Setenv(k, "data")
	}
	for _, d := range []string{appRootDir(), volatileRootDir()} {
		if !filepath.IsAbs(d) {
			t.Errorf("%q is relative", d)
		}
	}
}
