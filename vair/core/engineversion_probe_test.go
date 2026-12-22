package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The first launch of a freshly extracted engine can be slow or fail outright
// (the antivirus is still scanning it). One failed attempt used to be the only
// one, and the session panel then said "present" for the whole run.
func TestTheVersionProbeTriesAgain(t *testing.T) {
	saved := versionProbeWaits
	versionProbeWaits = []time.Duration{0, 0, 0}
	t.Cleanup(func() { versionProbeWaits = saved })
	t.Setenv("VAIR_FAKE_ENGINE_VERSION", "sing-box version 1.13.16")

	// Not registered yet, then a path that cannot run, then the real one.
	paths := []string{"", filepath.Join(t.TempDir(), "missing.exe"), os.Args[0]}
	n := 0
	out, err := engineVersionOutput(func() string { p := paths[n]; n++; return p })
	if err != nil {
		t.Fatalf("gave up after %d attempts: %v", n, err)
	}
	if major, minor, ok := parseSingboxVersion(out); !ok || major != 1 || minor != 13 {
		t.Fatalf("read %q", out)
	}
}

func TestTheVersionProbeStopsWhenNothingAnswers(t *testing.T) {
	saved := versionProbeWaits
	versionProbeWaits = []time.Duration{0, 0}
	t.Cleanup(func() { versionProbeWaits = saved })
	n := 0
	if _, err := engineVersionOutput(func() string { n++; return "" }); err == nil {
		t.Fatal("no engine, no error")
	}
	if n != 2 {
		t.Fatalf("%d attempts, want 2", n)
	}
}
