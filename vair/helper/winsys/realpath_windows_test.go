package winsys

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// junction makes link a junction to a folder and returns link.
func junction(t *testing.T, link, target string) string {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	t.Cleanup(func() { os.Remove(link) }) //nolint:errcheck // the link, not the folder
	return link
}

// The name RealPath gives is the one a running program is seen under.
func TestRealPathIsWhatARunningProgramIsCalled(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a program")
	}
	top := t.TempDir()
	real := filepath.Join(top, "The real folder")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	buildSleeper(t, real, "xray.exe")
	link := junction(t, filepath.Join(top, "link"), real)
	for _, start := range []string{filepath.Join(link, "xray.exe"), RealPath(filepath.Join(link, "xray.exe"))} {
		cmd := exec.Command(start)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		seen, err := processPath(uint32(cmd.Process.Pid))
		cmd.Process.Kill() //nolint:errcheck
		cmd.Wait()         //nolint:errcheck
		if err != nil {
			t.Fatal(err)
		}
		if want := RealPath(start); !strings.EqualFold(seen, want) {
			t.Errorf("started as %s: Windows says %s, RealPath %s", start, seen, want)
		}
	}
}

func TestRealPathOfWhatIsNotThere(t *testing.T) {
	top := t.TempDir()
	real := filepath.Join(top, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := junction(t, filepath.Join(top, "link"), real)
	want := filepath.Join(RealPath(real), "xray.exe")
	if got := RealPath(filepath.Join(link, "xray.exe")); got != want {
		t.Errorf("a file still to be written: %s, want %s", got, want)
	}
	for _, p := range []string{"", `Z:\nowhere\at\all\xray.exe`} {
		if got := RealPath(p); got != p {
			t.Errorf("%q became %q", p, got)
		}
	}
}

func TestSamePath(t *testing.T) {
	top := t.TempDir()
	real := filepath.Join(top, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := junction(t, filepath.Join(top, "link"), real)
	a, b := filepath.Join(real, "Vair.exe"), filepath.Join(link, "vair.EXE")
	if !SamePath(a, b) || !SamePath(b, a) || !SamePath(a, a) {
		t.Error("one file by two names was taken for two")
	}
	if SamePath(a, filepath.Join(link, "other.exe")) || SamePath("", "") || SamePath(a, "") {
		t.Error("two files were taken for one")
	}
}
