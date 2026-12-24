//go:build !windows

package killswitch

import (
	"errors"
	"vair/internal/osutil"
)

// The persistent kill-switch is Windows-only for now.
//
// On Linux the block belongs in nftables, added and removed by the privileged
// helper — the same place the TUN device and its routes already live. That work
// is not written yet, and a safety switch that silently does nothing is worse
// than one that is honestly absent, so these are no-ops and the capability says
// so.

func Engage(string, Policy) error { return errUnavailable }
func Release()                    {}
func ReleaseStale()               {}
func ForceRelease()               {}
func Held() bool                  { return false }

// The tunnel's block: session_windows.go, session_linux.go.

// FiltersPresent: the block is the helper's on Linux, gone with the tunnel.
func FiltersPresent() bool { return false }

// HeldForTunnel: there is no block of ours to describe.
func HeldForTunnel() (tunnel, known bool) { return false, false }

// ReleaseHint names the way out without the window; Windows only.
func ReleaseHint() string { return "" }

// ReleaseFromCommandLine is `--release-block`; the Linux block is the
// helper's and goes with it.
func ReleaseFromCommandLine() int { return 0 }

// AnyInPlace reports a block of ours; Windows only.
func AnyInPlace() bool { return false }

var errUnavailable = errors.New("the persistent kill-switch is Windows-only for now")

// FindStray has nothing to look at where there is no firewall block
// to begin with.
func FindStray(bool) {}

// Reconcile has no firewall to reconcile with here.
func Reconcile() bool { return false }

// Available: there are no blocks of the app's own here.
func Available() bool { return osutil.Privileged() }
