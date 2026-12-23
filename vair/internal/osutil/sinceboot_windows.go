package osutil

import (
	"time"

	"golang.org/x/sys/windows"
)

// SinceBoot is the time since the computer was started, sleep included. It
// does not depend on the clock, which may be set or corrected at any moment.
func SinceBoot() time.Duration { return windows.DurationSinceBoot() }
