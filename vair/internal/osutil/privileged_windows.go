package osutil

import "golang.org/x/sys/windows"

// Privileged reports whether we can do the things TUN mode needs — create the
// adapter, rewrite the routing table, install the WFP filter: whether the
// process runs elevated.
func Privileged() bool { return windows.GetCurrentProcessToken().IsElevated() }
