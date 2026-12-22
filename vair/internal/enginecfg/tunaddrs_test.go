package enginecfg

import (
	"net/netip"
	"testing"

	"vair/helper/api"
)

// The DPI bypass keeps the tunnel's own addresses out of its capture by the
// prefixes the helper knows (api.TUNPrefix4/6). An address given to the TUN
// adapter outside them would put the tunnel's packets back in front of the
// bypass, whose fakes the engine's stack takes for data.
func TestTUNAddressesAreTheOnesTheBypassSkips(t *testing.T) {
	for _, c := range []struct{ addr, prefix string }{
		{tunAddress4, api.TUNPrefix4},
		{IPv6TunAddress, api.TUNPrefix6},
	} {
		got := netip.MustParsePrefix(c.addr).Masked().String()
		if got != c.prefix {
			t.Errorf("TUN address %s is in %s, the bypass skips %s", c.addr, got, c.prefix)
		}
		a := netip.MustParsePrefix(c.addr).Addr()
		found := false
		for _, s := range api.TUNAddrs() {
			if s == a {
				found = true
			}
		}
		if !found {
			t.Errorf("TUN address %s is not in api.TUNAddrs()", a)
		}
	}
}
