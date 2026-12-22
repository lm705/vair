package osutil

import (
	"os/exec"
	"syscall"
)

// PrepareProc puts the child in its own process group and ties its life to ours.
//
// Setpgid is what lets KillTree reach a process the child has started: it gives
// the whole subtree one negative PID to signal. A grandchild left alive would
// hold the local port, and the next connect would fail to bind with no obvious
// cause.
//
// Pdeathsig covers the case KillTree cannot: the app never gets to run its own
// teardown. Observed, not theorised — `kill -9` on the GUI during a TUN session
// left xray running with a config full of proxy credentials, reparented to init,
// for as long as the machine stayed up. The helper cleans up its own engine when
// the socket closes, but xray is OUR child and nothing was watching it.
//
// The known caveat is that the kernel delivers this when the THREAD that forked
// exits, not the process — and Go may retire an OS thread under a goroutine.
// It is safe here because engines are only ever started from binding calls,
// which Wails dispatches either on an ordinary scheduler thread (Go parks those,
// it does not exit them) or on the GTK main thread, which outlives everything.
// A short-lived cgo callback thread would be the dangerous case, and no engine
// is started from one.
func PrepareProc(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
}

// KillTree ends cmd and its process group and waits for it to be gone. SIGTERM
// first so the engine can close its tunnel cleanly, SIGKILL if it doesn't go.
//
// The negative PID is what reaches the group: PrepareProc made the child its
// leader, so the group's number is the child's.
func KillTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if gone(cmd.Process) {
			return
		}
		pid := cmd.Process.Pid
		if pgid, err := syscall.Getpgid(pid); err == nil && pgid == pid {
			syscall.Kill(-pid, sig) //nolint:errcheck
		} else {
			cmd.Process.Signal(sig) //nolint:errcheck
		}
		// Bounded even after SIGKILL: a process stuck in uninterruptible sleep
		// would otherwise hang the whole disconnect path.
		if waitGone(cmd.Process) {
			return
		}
	}
}
