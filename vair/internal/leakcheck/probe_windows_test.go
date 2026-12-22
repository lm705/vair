package leakcheck

import (
	"net/netip"
	"testing"
)

// On a machine with a network the probe has somewhere to leave from, and the
// tunnel's own adapter is never one of them.
func TestPhysicalSourcesSkipTheTunnel(t *testing.T) {
	srcs, err := PhysicalSources()
	if err != nil {
		t.Skipf("no network on this machine: %v", err)
	}
	if len(defaultRouteLUIDs()) == 0 {
		t.Error("an adapter leads to the internet and no default route was found")
	}
	for _, s := range srcs {
		if !s.Addr.IsValid() || s.Addr.IsLoopback() || s.Addr.IsLinkLocalUnicast() {
			t.Errorf("%s: %v is not an address a leak leaves from", s.Adapter, s.Addr)
		}
		if len(s.Adapter) >= 4 && (s.Adapter[:4] == "vair" || s.Adapter[:4] == "Vair") {
			t.Errorf("the tunnel %q was taken for a physical adapter", s.Adapter)
		}
	}
	if isULA(netip.MustParseAddr("2001:db8::1")) || !isULA(netip.MustParseAddr("fd12::1")) {
		t.Error("unique-local detection is wrong")
	}
}
