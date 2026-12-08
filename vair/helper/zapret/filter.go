package zapret

import (
	"net/netip"
	"strings"
)

// The interception filter's exclusions: the one piece the service must force on
// top of any preset, because it is a safety property, not a strategy. winws2
// intercepts by port with WinDivert, and WinDivert takes packets off the wire
// before any winws2 profile is consulted — so a packet to the VPN server, or to
// a fakeip address that sing-box routes into the tunnel, is cut and faked by the
// DPI engine on traffic that is already going through the VPN and does not need
// it. Left in, that both corrupts the tunnel and, measured by NetZapret, drops
// its throughput tenfold while winws2 burns a core. The only place to keep those
// packets out is WinDivert's own filter.
//
// winws2 exposes it as --wf-raw-filter, "a partial raw WinDivert filter combined
// by AND", one allowed. Two facts about WinDivert's filter language decide the
// shape of what goes there, both verified by NetZapret against WinDivert's own
// WinDivertHelperCompileFilter/EvalFilter (there is no reason to re-derive them,
// and the local machine cannot — it is not behind the DPI this guards against):
//
//   - there is no working negation: !(…), not(…) and a negated parenthesis do
//     not parse, so winws2 would refuse to start with one;
//   - a field that is absent on a packet makes its test false, so "ip.DstAddr !=
//     X" is false for every IPv6 packet and would drop all of IPv6 from capture.
//
// So an exclusion is written as a ternary — "(<matches something to exclude> ?
// false : true)" — which is true (intercept) for everything except the packets
// that match, and references ip.* and ipv6.* only in positive tests. ANDed into
// the capture, it removes exactly the excluded packets.
//
// WinDivert already drops the private ranges (10/8, 172.16/12, 192.168/16,
// 169.254/16) and fc00::/7 itself when --wf-filter-lan is on (its default), so
// the LAN and the v6 fakeip range need no test here.

// ExcludeLimit caps how many addresses go into the filter. WinDivert's compiled
// filter has a length limit — NetZapret measured the widest shipped preset
// refusing a filter past ~52–60 addresses — and each address is two tests
// (source and destination). Forty leaves room under the tightest preset; any
// servers past it stay in capture, which the caller reports rather than failing
// the start.
const ExcludeLimit = 40

// ExcludeFilter returns the --wf-raw-filter value that keeps the tunnel's own
// traffic out of interception: the fakeip range (whose addresses sing-box
// routes into the TUN), the TUN adapter's own addresses, and the VPN servers
// the engine dials. It returns "" when there is nothing to exclude.
//
// fakeRange is the v4 fakeip prefix (198.18.0.0/15) or the zero Prefix for
// none. tun and servers are addresses; together they are capped at
// ExcludeLimit, tun first since dropping a server from the filter only leaves it
// in capture while dropping the TUN would corrupt the tunnel.
func ExcludeFilter(fakeRange netip.Prefix, tun, servers []netip.Addr) string {
	var tests []string

	if fakeRange.IsValid() && fakeRange.Addr().Is4() {
		first, last := v4Bounds(fakeRange)
		tests = append(tests,
			"(ip.DstAddr>="+first+" and ip.DstAddr<="+last+")",
			"(ip.SrcAddr>="+first+" and ip.SrcAddr<="+last+")",
		)
	}

	n := 0
	for _, a := range append(append([]netip.Addr{}, tun...), servers...) {
		if n >= ExcludeLimit {
			break
		}
		a = a.WithZone("") // a scope id has no place in a filter
		field := "ip"
		if a.Is6() {
			field = "ipv6"
		}
		s := a.String()
		tests = append(tests,
			field+".DstAddr="+s,
			field+".SrcAddr="+s,
		)
		n++
	}

	if len(tests) == 0 {
		return ""
	}
	return "(" + strings.Join(tests, " or ") + " ? false : true)"
}

// v4Bounds returns the first and last address of a v4 prefix, as strings for
// the filter.
func v4Bounds(p netip.Prefix) (first, last string) {
	p = p.Masked()
	b := p.Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	host := uint32(0)
	if bits := p.Bits(); bits < 32 {
		host = 0xffffffff >> bits
	}
	lo := v &^ host
	hi := v | host
	return netip.AddrFrom4([4]byte{byte(lo >> 24), byte(lo >> 16), byte(lo >> 8), byte(lo)}).String(),
		netip.AddrFrom4([4]byte{byte(hi >> 24), byte(hi >> 16), byte(hi >> 8), byte(hi)}).String()
}
