package wfp

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

// conn is one connection as the filters see it.
type conn struct {
	app      string
	iface    uint64
	to       string // the remote address
	port     uint16
	proto    uint8
	loopback bool
}

func (c wfpCond) holds(p conn) bool {
	switch c.field {
	case fwpmConditionFlags:
		return p.loopback
	case fwpmConditionALEAppID:
		return c.app == p.app
	case fwpmConditionIPLocalInterface, fwpmConditionIPForwardInterface:
		return c.u64 == p.iface
	case fwpmConditionIPRemoteAddress:
		return c.prefix.Contains(netip.MustParseAddr(p.to))
	case fwpmConditionIPRemotePort:
		if c.match == fwpMatchRange {
			return c.lo <= p.port && p.port <= c.hi
		}
		return c.u16 == p.port
	case fwpmConditionIPProtocol:
		return c.u8 == p.proto
	}
	panic("a condition the test does not know")
}

// passes is what the filtering engine decides within a sublayer: the heaviest
// filter that matches, where conditions on one field are alternatives. Two of
// the same weight that disagree are a mistake in the policy.
func passes(t *testing.T, specs []wfpFilterSpec, layer windows.GUID, p conn) bool {
	t.Helper()
	best, verdict := -1, uint32(0)
	for _, s := range specs {
		if s.layer != layer {
			continue
		}
		fields := map[windows.GUID]bool{}
		for _, c := range s.conds {
			fields[c.field] = fields[c.field] || c.holds(p)
		}
		match := true
		for _, ok := range fields {
			match = match && ok
		}
		if !match {
			continue
		}
		if int(s.weight) == best && s.action != verdict {
			t.Errorf("%q and another filter of its weight disagree on %+v", s.name, p)
		}
		if int(s.weight) > best {
			best, verdict = int(s.weight), s.action
		}
	}
	if best < 0 {
		t.Fatalf("no filter decides %+v", p)
	}
	return verdict == fwpActionPermit
}

// With "IPv6: Blocked" and the kill-switch off, what goes around the tunnel over
// IPv6 is refused: a program bound to the physical adapter, Windows' own
// connectivity check, and the questions to the system's DNS servers, the engine's
// among them. IPv4 is none of this block's business.
func TestBlockedIPv6IsKeptInWithoutTheKillSwitch(t *testing.T) {
	const engine, browser = `C:\vair\bin\sing-box.exe`, `C:\browser.exe`
	const tunnel, ethernet = 9, 5
	specs := ipv6Policy(BlockOptions{
		Tunnel: tunnel, Apps: []string{engine, `C:\vair\Vair.exe`},
		Servers: []netip.Addr{netip.MustParseAddr("2001:db8::5"), netip.MustParseAddr("192.0.2.5")},
		Bypass:  Bypass{TCP: []PortRange{{443, 443}}},
	})
	out, in, forward, packets := fwpmLayerALEAuthConnectV6, fwpmLayerALEAuthRecvAcceptV6, fwpmLayerIPForwardV6, fwpmLayerOutboundTransportV6
	for _, c := range []struct {
		what  string
		layer windows.GUID
		p     conn
		want  bool
	}{
		{"a program bound to the adapter", out, conn{browser, ethernet, "2001:db8::1", 443, 6, false}, false},
		{"its DNS", out, conn{browser, ethernet, "2001:db8::53", 53, 17, false}, false},
		{"a ping", out, conn{browser, ethernet, "2001:db8::1", 0, 58, false}, false},
		{"a program in the tunnel", out, conn{browser, tunnel, "2001:db8::1", 443, 6, false}, true},
		{"its DNS in the tunnel", out, conn{browser, tunnel, "2001:db8::53", 53, 17, false}, true},
		{"loopback", out, conn{browser, 1, "::1", 53, 17, true}, true},
		{"the local network", out, conn{browser, ethernet, "fe80::1", 443, 6, false}, true},
		{"the router's DNS", out, conn{browser, ethernet, "fd00::1", 53, 17, false}, true},
		{"DHCPv6", out, conn{browser, ethernet, "ff02::1:2", 547, 17, false}, true},
		{"the engine to a server", out, conn{engine, ethernet, "2001:db8::7", 443, 6, false}, true},
		{"the engine's DNS", out, conn{engine, ethernet, "2001:db8::53", 53, 17, false}, false},
		{"its packets, whatever let them this far", packets, conn{engine, ethernet, "2001:db8::53", 53, 17, false}, false},
		{"the same over TCP", packets, conn{engine, ethernet, "2001:db8::53", 53, 6, false}, false},
		{"DNS packets into the tunnel", packets, conn{browser, tunnel, "2001:db8::53", 53, 17, false}, true},
		{"DNS packets on loopback", packets, conn{browser, 1, "::1", 53, 17, true}, true},
		{"DNS packets to the router", packets, conn{engine, ethernet, "fe80::1", 53, 17, false}, true},
		{"packets to the VPN server, on port 53", packets, conn{engine, ethernet, "2001:db8::5", 53, 17, false}, true},
		{"the engine to the VPN server, on port 53", out, conn{engine, ethernet, "2001:db8::5", 53, 17, false}, true},
		{"the DPI bypass's packets", out, conn{systemApp, ethernet, "2001:db8::7", 443, 6, false}, true},
		{"the system's others", out, conn{systemApp, ethernet, "2001:db8::7", 445, 6, false}, false},
		{"a connection from outside", in, conn{browser, ethernet, "2001:db8::1", 50000, 6, false}, false},
		{"one to the engine", in, conn{engine, ethernet, "2001:db8::1", 50000, 6, false}, false},
		{"one from the local network", in, conn{browser, ethernet, "fe80::2", 50000, 6, false}, true},
		{"one out of the tunnel", in, conn{browser, tunnel, "2001:db8::1", 50000, 6, false}, true},
		{"another device's", forward, conn{"", ethernet, "2001:db8::1", 443, 6, false}, false},
		{"another device's, in the tunnel", forward, conn{"", tunnel, "2001:db8::1", 443, 6, false}, true},
	} {
		if got := passes(t, specs, c.layer, c.p); got != c.want {
			t.Errorf("%s: passes %v, want %v", c.what, got, c.want)
		}
	}
	for _, s := range specs {
		if s.layer != out && s.layer != in && s.layer != forward && s.layer != packets {
			t.Errorf("%q is not on an IPv6 layer", s.name)
		}
	}
}
