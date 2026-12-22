package osutil

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// killTreeGrace is how long KillTree waits for a child to exit on its own
// before escalating. The engines close their tunnel on the way out, so give
// them a moment — but not so long that disconnecting feels stuck.
const killTreeGrace = 1500 * time.Millisecond

// KillTree never acts on a process that has ended: its number is free for the
// next one that starts, and a kill by number would end that one instead. What
// knows that it has ended is the goroutine in cmd.Wait that whoever started the
// process keeps; without one KillTree waits out its grace.

// gone reports whether the process has ended and been waited for. Windows says
// EINVAL then: Go counts a process that was waited for as released there.
func gone(p *os.Process) bool {
	err := p.Signal(syscall.Signal(0))
	return errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.EINVAL)
}

// waitGone waits up to killTreeGrace for that.
func waitGone(p *os.Process) bool {
	for end := time.Now().Add(killTreeGrace); !gone(p); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}
