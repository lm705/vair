//go:build windows

package winsys

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The sweep matches every vair-* adapter, so it must be told which one is in
// use. Without that, a sweep started by a teardown could remove the adapter the
// connect right behind it had just created — sing-box carried on with no
// interface, the window said connected, and the traffic went out the physical
// one until an explicit disconnect.
func TestSweepLeavesTheLiveAdapterAlone(t *testing.T) {
	plain := ReapScript("")
	if !strings.Contains(plain, "Remove-NetAdapter") || strings.Contains(plain, "Where-Object") {
		t.Errorf("with nothing live the sweep should be unfiltered: %s", plain)
	}
	guarded := ReapScript("vair-1765432100")
	if !strings.Contains(guarded, `$_.Name -ne 'vair-1765432100'`) {
		t.Errorf("the live adapter is not excluded: %s", guarded)
	}
	if strings.Index(guarded, "Where-Object") > strings.Index(guarded, "Remove-NetAdapter") {
		t.Errorf("the filter must come before the removal: %s", guarded)
	}
	// A quote in a name would end the PowerShell string early and change what
	// the command does; our names never contain one, but the escaping is what
	// makes that a property of the code rather than of the naming.
	if got := ReapScript("vair-o'brien"); !strings.Contains(got, `'vair-o''brien'`) {
		t.Errorf("quote not escaped: %s", got)
	}
}

// The question asked before a sweep is the one the sweep's own filter answers:
// the same prefixes, case-insensitively, and the live adapter never counts —
// a teardown with only the live adapter left has nothing to remove.
func TestTheSweepIsStartedOnlyForAnAdapterItWouldTake(t *testing.T) {
	cases := []struct {
		names    []string
		prefixes []string
		except   string
		want     bool
	}{
		{[]string{"Ethernet", "Wi-Fi"}, reapPrefixes, "", false},
		{[]string{"Ethernet", "vair-1765432100"}, reapPrefixes, "", true},
		{[]string{"Ethernet", "VAIR-1765432100"}, reapPrefixes, "", true},
		{[]string{"xc-tun-42"}, reapPrefixes, "", true},
		{[]string{"vair-live"}, reapPrefixes, "vair-live", false},
		{[]string{"vair-live", "vair-old"}, reapPrefixes, "vair-live", true},
		{[]string{"Vair-Live"}, reapPrefixes, "vair-live", false},
		// At a start, 1.10's adapter belongs to a copy of 1.10 that is running.
		{[]string{"xc-tun-42"}, startPrefixes, "", false},
		{[]string{"vair-1"}, startPrefixes, "", true},
		{[]string{"my-vair-adapter"}, reapPrefixes, "", false},
	}
	for _, c := range cases {
		if got := anyAdapterMatches(c.names, c.prefixes, c.except); got != c.want {
			t.Errorf("%v %v except %q = %v, want %v", c.names, c.prefixes, c.except, got, c.want)
		}
	}
	if _, known := adaptersPresent(reapPrefixes, ""); !known {
		t.Error("the adapters could not be listed")
	}
}

// The sweep that runs at a start has one rule that matters more than the rest:
// it must not reach into another program. The user keeps the 1.10 release on
// the same machine, and its engines carry the same image names as ours — kill
// by name and a start of this program takes down a tunnel somebody else's copy
// is running.
func TestTheStartupSweepMatchesEnginesByPathAndAdaptersByOurName(t *testing.T) {
	ours := []string{`C:\vair\bin\xray.exe`, `C:\vair\bin\sing-box.exe`}
	if !nameIsOneOf("sing-box.exe", ours) || !nameIsOneOf("XRAY.EXE", ours) || nameIsOneOf("winws2.exe", ours) {
		t.Error("the image-name narrowing is wrong")
	}
	if !isEngine(`C:\vair\bin\sing-box.exe`, ours) || !isEngine(`c:\VAIR\bin\Sing-Box.exe`, ours) {
		t.Error("our own engine is not recognised")
	}
	if isEngine(`C:\Program Files\Vair 1.10\bin\sing-box.exe`, ours) {
		t.Error("another installation's engine with the same name is taken for ours")
	}
	if isEngine("", ours) || isEngine("", []string{""}) {
		t.Error("a process whose path could not be read is taken for ours")
	}
	for _, want := range []string{`Get-NetAdapter -Name 'vair-*'`, `Remove-NetAdapter -Confirm:$false`} {
		if !strings.Contains(StartAdapterScript, want) {
			t.Errorf("the startup sweep is missing %q:\n%s", want, StartAdapterScript)
		}
	}
	if strings.Contains(StartAdapterScript, "xc-tun-") {
		t.Error("the startup sweep takes xc-tun-* — that is 1.10's adapter, and at a start the only thing owning one is a copy of 1.10 that is running")
	}
}

// buildSleeper compiles a tiny windowless program that runs for a minute.
func buildSleeper(t *testing.T, dir, name string) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "main.go")
	prog := "package main\n\nimport \"time\"\n\nfunc main() { time.Sleep(time.Minute) }\n"
	if err := os.WriteFile(src, []byte(prog), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-ldflags", "-H=windowsgui", "-o", out, src)
	cmd.Dir = filepath.Dir(src)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, b)
	}
	return out
}

// The engine is stopped by its path, natively, and only it: a program of the
// same name started from elsewhere keeps running.
func TestStopEnginesTakesOnlyTheProcessFromOurPath(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs two programs")
	}
	ours := buildSleeper(t, t.TempDir(), "sing-box.exe")
	theirs := buildSleeper(t, t.TempDir(), "sing-box.exe")
	a := exec.Command(ours)
	b := exec.Command(theirs)
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.Process.Kill() //nolint:errcheck
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	defer b.Process.Kill() //nolint:errcheck

	aDone := make(chan struct{})
	bDone := make(chan struct{})
	go func() { a.Wait(); close(aDone) }() //nolint:errcheck
	go func() { b.Wait(); close(bDone) }() //nolint:errcheck
	time.Sleep(300 * time.Millisecond)     // both up and running

	StopEngines([]string{"", ours})

	select {
	case <-aDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine from our path is still running")
	}
	select {
	case <-bDone:
		t.Fatal("the program from the other path was stopped")
	case <-time.After(time.Second):
	}
	b.Process.Kill() //nolint:errcheck
	<-bDone

	StopEngines(nil)          // nothing to do, and no harm
	StopEngines([]string{""}) // an engine not on disk yet
}

// An engine left running is ours whichever name its folder was opened by.
func TestStopEnginesThroughALinkedFolder(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a program")
	}
	top := t.TempDir()
	real := filepath.Join(top, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	buildSleeper(t, real, "sing-box.exe")
	link := filepath.Join(junction(t, filepath.Join(top, "link"), real), "sing-box.exe")
	cmd := exec.Command(link)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill() //nolint:errcheck
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }() //nolint:errcheck
	time.Sleep(300 * time.Millisecond)
	StopEngines([]string{link})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine is still running")
	}
}
