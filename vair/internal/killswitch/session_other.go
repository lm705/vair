//go:build !windows && !linux

package killswitch

// No tunnel block where there is no TUN mode to hold one for.
func engageForTunnel(string, blockPolicy)   {}
func releaseTunnelBlock()                   {}
func handOverTunnelBlock()                  {}
func engageBeforeEngine(blockPolicy) func() { return func() {} }
func tunnelBlockHeld() bool                 { return false }

// The proxy kill-switch is Windows-only (persistent_other.go): there is no
// session block to put up for it here.
const proxyBlockIsSessions = false

func engageProxySessionBlock(blockPolicy) (bool, error) { return false, nil }
