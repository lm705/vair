package killswitch

// The tunnel's block on Linux is the helper's.

func EngageTunnel(_ string, p Policy) error { return helperEngage(p) }
func ReleaseSession()                       { helperRelease() }
func SessionHeld() bool                     { return helperHeld() || keptRecently() }

// HandOver has nothing left to do here: the teardown already asked
// the helper to keep the block (StopForHandover), and the helper runs the grace.
func HandOver() {}

// BlockIPv6 has nothing to do here, for the same reason as EngageStart: the
// helper's guard keeps IPv6 in.
func BlockIPv6(string, Policy) (func(), error) { return func() {}, nil }

// EngageStart has nothing to do here: the engine always runs in the
// helper, which puts its block up before it (see the helper's startTUN).
func EngageStart(Policy) func() { return func() {} }

// The proxy kill-switch is Windows-only (persistent_other.go): there is no
// session block to put up for it here.
const ProxyBlockIsSessions = false

func EngageProxy(Policy) (bool, error) { return false, nil }
