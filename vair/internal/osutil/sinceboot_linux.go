package osutil

import (
	"time"

	"golang.org/x/sys/unix"
)

// SinceBoot is the time since the computer was started, sleep included. It
// does not depend on the clock, which may be set or corrected at any moment.
func SinceBoot() time.Duration {
	var t unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &t) != nil {
		return time.Since(processStart)
	}
	return time.Duration(t.Nano())
}

var processStart = time.Now()
