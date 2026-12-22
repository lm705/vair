package core

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"vair/internal/osutil"
)

// An engine started by Vair ends when Vair ends — here, a process that stands
// in for Vair starts a long-running child, ties it, and exits without any
// teardown, the way a crash does. The child must not outlive it.
func TestAnEngineEndsWithVair(t *testing.T) {
	if os.Getenv("VAIR_JOB_STANDIN") == "1" {
		cmd := exec.Command("ping", "-n", "60", "127.0.0.1")
		osutil.PrepareProc(cmd)
		if err := cmd.Start(); err != nil {
			fmt.Println("start:", err)
			os.Exit(2)
		}
		tieToVair(cmd)
		fmt.Println(cmd.Process.Pid)
		os.Exit(0) // no teardown at all
	}
	standin := exec.Command(os.Args[0], "-test.run=^TestAnEngineEndsWithVair$")
	standin.Env = append(os.Environ(), "VAIR_JOB_STANDIN=1")
	out, err := standin.Output()
	if err != nil {
		t.Fatalf("stand-in: %v (%s)", err, out)
	}
	var pid int
	for _, line := range strings.Split(string(out), "\n") {
		if n, err := strconv.Atoi(strings.TrimSpace(line)); err == nil {
			pid = n
			break
		}
	}
	if pid == 0 {
		t.Fatalf("no engine pid from the stand-in: %q", out)
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return // already gone
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	if ev, _ := windows.WaitForSingleObject(h, 5000); ev != windows.WAIT_OBJECT_0 {
		windows.TerminateProcess(h, 1) //nolint:errcheck
		t.Fatal("the engine outlived the process that started it")
	}
}
