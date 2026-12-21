package core

// The tunnel's block on Linux is the helper's (tunnelblock_helper.go).

func engageTunnelBlock(string) { helperEngageTunnelBlock() }
func releaseTunnelBlock()      { helperReleaseTunnelBlock() }
func tunnelBlockHeld() bool    { return helperTunnelBlockHeld() }

// handOverTunnelBlock has nothing left to do here: the teardown already asked
// the helper to keep the block (StopForHandover), and the helper runs the grace.
func handOverTunnelBlock() {}

// engageStartBlock has nothing to do here: the engine always runs in the
// helper, which puts its block up before it (see the helper's startTUN).
func engageStartBlock() func() { return func() {} }

// The proxy kill-switch is Windows-only (killswitch_other.go): there is no
// session block to put up for it here.
const proxyBlockIsSessions = false

func engageProxySessionBlock() (bool, error) { return false, nil }
