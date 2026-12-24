package osutil

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

func sleeper(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSleeper$")
	cmd.Env = append(os.Environ(), "VAIR_SLEEPER=1")
	PrepareProc(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// TestSleeper is the process the test below ends.
func TestSleeper(t *testing.T) {
	if os.Getenv("VAIR_SLEEPER") == "1" {
		time.Sleep(30 * time.Second)
	}
}

func TestKillTreeEndsTheProcessAndReturnsOnceItHas(t *testing.T) {
	cmd := sleeper(t)
	ended := make(chan struct{})
	go func() { cmd.Wait(); close(ended) }() //nolint:errcheck
	start := time.Now()
	KillTree(cmd)
	if took := time.Since(start); took > killTreeGrace {
		t.Errorf("took %v", took)
	}
	if !gone(cmd.Process) {
		t.Fatal("returned with the process still running")
	}
	<-ended

	// Ended before: nothing to do, and nothing to wait for.
	start = time.Now()
	KillTree(cmd)
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Errorf("a process that had ended took %v", took)
	}
	KillTree(nil)
	KillTree(&exec.Cmd{})
}
