package core

import (
	"net/netip"
	"testing"
)

// On a machine with a network the probe has somewhere to leave from, and the
// tunnel's own adapter is never one of them.
func TestPhysicalSourcesSkipTheTunnel(t *testing.T) {
	srcs, err := physicalSources()
	if err != nil {
		t.Skipf("no network on this machine: %v", err)
	}
	for _, s := range srcs {
		if !s.addr.IsValid() || s.addr.IsLoopback() || s.addr.IsLinkLocalUnicast() {
			t.Errorf("%s: %v is not an address a leak leaves from", s.adapter, s.addr)
		}
		if len(s.adapter) >= 4 && (s.adapter[:4] == "vair" || s.adapter[:4] == "Vair") {
			t.Errorf("the tunnel %q was taken for a physical adapter", s.adapter)
		}
	}
	if isULA(netip.MustParseAddr("2001:db8::1")) || !isULA(netip.MustParseAddr("fd12::1")) {
		t.Error("unique-local detection is wrong")
	}
}
