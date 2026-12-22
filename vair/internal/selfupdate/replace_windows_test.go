//go:build windows

package selfupdate

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vair/helper/winsys"

	"vair/internal/osutil"
)

// buildTestProgram compiles a tiny windowless program that writes its PID to
// <exe>.pid, then runs for ms milliseconds and exits with code.
func buildTestProgram(t *testing.T, dir, name string, ms, code int) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "main.go")
	prog := `package main

import (
	"os"
	"strconv"
	"time"
)

func main() {
	exe, _ := os.Executable()
	os.WriteFile(exe+".pid", []byte(strconv.Itoa(os.Getpid())), 0o644)
	time.Sleep(` + strconv.Itoa(ms) + ` * time.Millisecond)
	os.Exit(` + strconv.Itoa(code) + `)
}
`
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

// runUpdateHelper runs the helper script for exe/newExe as the update would,
// with a process that has already ended standing in for the old Vair.
func runUpdateHelper(t *testing.T, exe, newExe string) {
	t.Helper()
	gone := exec.Command("cmd.exe", "/c", "exit 0")
	osutil.PrepareProc(gone)
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	script := updateHelperScript(gone.ProcessState.Pid(), exe, newExe, false)
	cmd := exec.Command("powershell.exe", winsys.PSArgs(script)...)
	osutil.PrepareProc(cmd)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v\n%s", err, b)
	}
}

// endStarted ends the program that wrote exe.pid, if it is still running.
func endStarted(exe string) {
	if b, err := os.ReadFile(exe + ".pid"); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			if p, err := os.FindProcess(pid); err == nil {
				p.Kill()
				p.Wait()
			}
		}
	}
}

func copyProgram(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err == nil {
		err = os.WriteFile(to, b, 0o755)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func sameFile(t *testing.T, a, b string) bool {
	t.Helper()
	x, err1 := os.ReadFile(a)
	y, err2 := os.ReadFile(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}

// A new build that fails at start is taken out again: the old exe is back in
// place and running, the failed one is left as <exe>.new.
func TestUpdateHelperPutsTheOldBuildBack(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two programs and runs the helper")
	}
	dir := t.TempDir()
	good := buildTestProgram(t, dir, "good.exe", 20000, 0)
	bad := buildTestProgram(t, dir, "bad.exe", 0, 3)
	exe := filepath.Join(dir, "app.exe")
	newExe := exe + ".new"
	copyProgram(t, good, exe)
	copyProgram(t, bad, newExe)
	defer endStarted(exe)

	runUpdateHelper(t, exe, newExe)

	if !sameFile(t, exe, good) {
		t.Error("the old build is not back in place")
	}
	if !sameFile(t, newExe, bad) {
		t.Error("the failed build is not left as .new")
	}
	if _, err := os.Stat(exe + ".old"); err == nil {
		t.Error(".old is still there")
	}
	time.Sleep(time.Second)
	if _, err := os.Stat(exe + ".pid"); err != nil {
		t.Error("the old build was not started again")
	}
}

// A new build that starts stays, with the old one kept as <exe>.old.
func TestUpdateHelperKeepsAWorkingBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two programs and runs the helper")
	}
	dir := t.TempDir()
	old := buildTestProgram(t, dir, "old.exe", 0, 0)
	good := buildTestProgram(t, dir, "good.exe", 20000, 0)
	exe := filepath.Join(dir, "app.exe")
	newExe := exe + ".new"
	copyProgram(t, old, exe)
	copyProgram(t, good, newExe)
	defer endStarted(exe)

	runUpdateHelper(t, exe, newExe)

	if !sameFile(t, exe, good) {
		t.Error("the new build is not in place")
	}
	if !sameFile(t, exe+".old", old) {
		t.Error("the old build is not kept as .old")
	}
	if _, err := os.Stat(newExe); err == nil {
		t.Error(".new is still there")
	}
}
