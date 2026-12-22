package osutil

import "os"

// Privileged reports whether we can do the things TUN mode needs — create the
// adapter, rewrite the routing table, install the WFP filter.
//
// Opening \\.\PHYSICALDRIVE0 is the cheap standard probe: it needs
// administrator, it touches nothing, and it needs no extra imports. A proper
// token check would be more precise and no more useful.
func Privileged() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	f.Close()
	return true
}
