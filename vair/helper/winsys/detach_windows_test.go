package winsys

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A script is started from a process in a job that lets nothing out, as one of
// the Task Scheduler's is. The job is entered by a copy of this test, which it
// is left to end with.
func TestStartPSFromAJobThatLetsNothingOut(t *testing.T) {
	const mark = "VAIR_TEST_JOB_MARK"
	if path := os.Getenv(mark); path != "" {
		j, err := windows.CreateJobObject(nil, nil)
		if err == nil {
			err = windows.AssignProcessToJobObject(j, windows.CurrentProcess())
		}
		if err != nil {
			t.Fatal(err)
		}
		out := exec.Command(PowerShell(), PSArgs("exit 0")...)
		out.SysProcAttr = &windows.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_BREAKAWAY_FROM_JOB}
		if err := out.Run(); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("precondition: the job lets a process out (%v)", err)
		}
		if err := StartPS("Set-Content -LiteralPath '" + PSQuote(path) + "' -Value started"); err != nil {
			t.Fatal(err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "started")
	cmd := exec.Command(os.Args[0], "-test.run=^TestStartPSFromAJobThatLetsNothingOut$")
	cmd.Env = append(os.Environ(), mark+"="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the script did not run")
		}
	}
}
