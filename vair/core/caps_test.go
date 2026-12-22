package core

import "testing"

// The reason must always explain the state: ready implies no reason, blocked
// implies one. A blocked TUN pill with an empty reason gives the UI nothing to
// show, which is how "the button does nothing" bugs reach users.
func TestCapsReasonMatchesReadiness(t *testing.T) {
	c := currentCaps()
	if c.TUNReady && c.TUNBlockReason != "" {
		t.Errorf("TUN is ready but carries block reason %q", c.TUNBlockReason)
	}
	if !c.TUNReady && c.TUNBlockReason == "" {
		t.Error("TUN is not ready but no block reason was set")
	}
}

// Every reason the backend emits has to be one the UI knows how to localise.
// A typo here surfaces as a blank chip rather than an error.
func TestCapsReasonIsKnownToken(t *testing.T) {
	known := map[string]bool{"": true, "unsupported": true, "no_singbox": true, "not_admin": true, "no_helper": true}
	if r := currentCaps().TUNBlockReason; !known[r] {
		t.Errorf("TUNBlockReason = %q, not one of the tokens the UI maps", r)
	}
}

// TUNReady may never be true where the platform has no TUN support at all —
// otherwise the UI would offer a mode that cannot start.
func TestCapsReadyImpliesSupported(t *testing.T) {
	c := currentCaps()
	if c.TUNReady && !c.TUN {
		t.Error("TUNReady is true while TUN support is false")
	}
}

// The backend must name its proxy backend whenever it claims the toggle works,
// so the UI can tell the user what it actually reaches.
func TestCapsProxyBackendNamed(t *testing.T) {
	c := currentCaps()
	if c.SystemProxy && c.SystemProxyBackend == "" {
		t.Error("SystemProxy is true but SystemProxyBackend is empty")
	}
	known := map[string]bool{"wininet": true, "gsettings": true, "kde": true, "env": true, "none": true}
	if !known[c.SystemProxyBackend] {
		t.Errorf("SystemProxyBackend = %q, not a known backend", c.SystemProxyBackend)
	}
}

// SelfUpdate drives which button the Updates panel shows; an unknown value
// would leave it with nothing to render.
func TestCapsSelfUpdateStrategy(t *testing.T) {
	known := map[string]bool{"inplace": true, "installer": true, "package": true, "appimage": true, "none": true}
	if s := currentCaps().SelfUpdate; !known[s] {
		t.Errorf("SelfUpdate = %q, not a known strategy", s)
	}
}
