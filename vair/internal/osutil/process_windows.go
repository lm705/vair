package osutil

import (
	"os/exec"
	"syscall"
)

const CreateNoWindow = 0x08000000

// BreakawayFromJob starts a process outside the job that ends ours with us.
const BreakawayFromJob = 0x01000000

// PrepareProc configures a child process before it is started. On Windows that
// means hiding the console window the engines would otherwise flash up.
//
// The name is deliberately not "hideProcess" any more: the Linux implementation
// uses this same hook to put the child in its own process group, without which
// KillTree cannot reach the grandchildren. It is load-bearing on one platform
// and cosmetic on the other, so it is named for when it runs, not what it does.
func PrepareProc(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags = CreateNoWindow
}

func RunHidden(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	PrepareProc(cmd)
	return cmd
}

// KillTree ends cmd and waits for it to be gone. The engines start no processes
// of their own on Windows, so the tree is the process.
func KillTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	cmd.Process.Kill() //nolint:errcheck // gone already
	waitGone(cmd.Process)
}
