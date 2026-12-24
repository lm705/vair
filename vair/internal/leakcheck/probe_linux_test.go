package leakcheck

import (
	"net/netip"
	"testing"
)

// The resolvers a leak would ask are read per link from resolvectl; a DoT
// server name after the address must not cost the address.
func TestLinkResolversAreReadPerLink(t *testing.T) {
	m := parseResolvectlDNS("Global:\nLink 2 (enp0s3): 8.8.8.8 1.1.1.1\nLink 3 (enp0s8): 192.168.0.1#router.lan\nLink 5 (vair0): 172.19.0.2 fdfe:dcba:9876::2\n")
	if got := m["enp0s3"]; len(got) != 2 || got[0] != netip.MustParseAddr("8.8.8.8") {
		t.Errorf("enp0s3: %v", got)
	}
	if got := m["enp0s8"]; len(got) != 1 || got[0] != netip.MustParseAddr("192.168.0.1") {
		t.Errorf("enp0s8: %v", got)
	}
	if _, ok := m["Global"]; ok {
		t.Error("the global line was taken for a link")
	}
}
