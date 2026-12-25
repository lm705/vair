package wfp

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

// packetHeld is whether the policy refuses a packet on its way out: from is its
// source address, iface the interface it leaves by.
func packetHeld(t *testing.T, o BlockOptions, layer windows.GUID, from string, iface uint64, loopback bool) bool {
	t.Helper()
	for _, s := range blockPolicy(o) {
		if s.layer != layer {
			continue
		}
		match := true
		for _, c := range s.conds {
			switch {
			case c.field == fwpmConditionIPLocalAddress && c.match == fwpMatchEqual:
				match = match && c.prefix.Contains(netip.MustParseAddr(from))
			case c.field == fwpmConditionIPLocalInterface && c.match == fwpMatchNotEqual:
				match = match && c.u64 != iface
			case c.field == fwpmConditionFlags && c.match == fwpMatchFlagsNoneSet:
				match = match && !loopback
			default:
				t.Fatalf("%q: a condition the test does not know", s.name)
			}
		}
		if match {
			return s.action == fwpActionBlock
		}
	}
	return false
}

// Windows moves a connection it let into the tunnel to the physical adapter when
// the tunnel refuses it a few times, and asks nobody again. A capture showed the
// real addresses of blocked sites in the clear, from the tunnel's own address,
// with the kill-switch on.
func TestTheTunnelsAddressStaysInTheTunnel(t *testing.T) {
	const tunnel, ethernet, loop = 9, 5, 1
	up, starting := BlockOptions{Tunnel: tunnel, LAN: true}, BlockOptions{Starting: true, LAN: true}
	around, proxy := BlockOptions{Tunnel: tunnel, V6Around: true}, BlockOptions{LAN: true}
	for _, c := range []struct {
		what     string
		o        BlockOptions
		from4    string
		from6    string
		iface    uint64
		loopback bool
		held4    bool
		held6    bool
	}{
		{"by the physical adapter", up, "172.19.0.1", "fdfe:dcba:9876::1", ethernet, false, true, true},
		{"into the tunnel", up, "172.19.0.1", "fdfe:dcba:9876::1", tunnel, false, false, false},
		{"to this machine", up, "172.19.0.1", "fdfe:dcba:9876::1", loop, true, false, false},
		{"the adapter's own address", up, "192.0.2.10", "2001:db8::10", ethernet, false, false, false},
		{"an address next to the tunnel's", up, "172.19.0.5", "fdfe:dcba:9876::5", ethernet, false, false, false},
		{"what the last tunnel left, before the next", starting, "172.19.0.1", "fdfe:dcba:9876::1", ethernet, false, true, true},
		{"the engine on its way to the server", starting, "192.0.2.10", "2001:db8::10", ethernet, false, false, false},
		{"IPv6 around the tunnel", around, "172.19.0.1", "2001:db8::10", ethernet, false, true, false},
		{"a proxy session", proxy, "172.19.0.1", "fdfe:dcba:9876::1", ethernet, false, false, false},
	} {
		if got := packetHeld(t, c.o, fwpmLayerOutboundIPPacketV4, c.from4, c.iface, c.loopback); got != c.held4 {
			t.Errorf("%s, IPv4: held %v, want %v", c.what, got, c.held4)
		}
		if got := packetHeld(t, c.o, fwpmLayerOutboundIPPacketV6, c.from6, c.iface, c.loopback); got != c.held6 {
			t.Errorf("%s, IPv6: held %v, want %v", c.what, got, c.held6)
		}
	}
}
