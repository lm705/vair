//go:build !windows && !linux

package leakcheck

// Probe: Windows and Linux have one (probe_windows.go,
// probe_linux.go); elsewhere there is no TUN mode to check.
func Probe(Claim) Result {
	return Result{Verdict: NoProbe}
}
