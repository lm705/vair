package winsys

import (
	"errors"
	"os/exec"

	"golang.org/x/sys/windows"
)

// StartPS starts a PowerShell script that goes on after this process has ended:
// it is what starts Vair again.
//
// Outside the job this process is in, where that is allowed: a job may end
// everything in it when Vair goes. The Task Scheduler, and some launchers, put a
// program into a job nothing may leave, and Windows refuses the start then. The
// script runs inside such a job, as Vair did. Vair started by a scheduled task
// could not update itself, nor restart as administrator.
func StartPS(script string) error {
	start := func(flags uint32) error {
		cmd := exec.Command(PowerShell(), PSArgs(script)...)
		cmd.Env = PSEnv()
		cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | flags}
		return cmd.Start()
	}
	err := start(windows.CREATE_BREAKAWAY_FROM_JOB)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		err = start(0)
	}
	return err
}
