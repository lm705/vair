package zapret

import (
	"fmt"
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
	f, _, _ := CaptureFilter(fakeRange, tun, nil, servers)
	return f
}

// The shape of the UDP VPN servers' handshakes, as WinDivert tests it: a QUIC
// Initial — a long header with the fixed bit (0b11xxxxxx) in a datagram padded
// to the 1200 bytes RFC 9000 asks of a client's Initial — or a WireGuard
// handshake initiation, 148 bytes of message type 1. The test is on the first
// byte alone, not on the three reserved bytes after it, which Cloudflare WARP
// fills. A QUIC packet never starts with 0x01 (its fixed bit is 0x40) and a
// WireGuard data packet starts with 0x04, so neither kind of server's tunnel
// packets fit either shape.
const handshakeShape = "udp.PayloadLength>=1200 and udp.Payload[0]>=0xC0 or udp.PayloadLength=148 and udp.Payload[0]=0x01"

// udpServerCost is what a UDP VPN server costs in ExcludeLimit's addresses: it
// is tested three times (source and destination in the filter, destination in
// the capture), plus its share of the handshake's shape. Measured against
// WinDivertHelperCompileFilter with the widest preset: each takes the place of
// about one and a half excluded addresses.
const udpServerCost = 2

// CaptureFilter is ExcludeFilter for an engine that also has UDP VPN servers:
// it returns the --wf-raw-filter value and the --wf-raw-part that captures
// those servers' handshakes and nothing else of theirs.
//
// The filter keeps the exclusion first — the fakeip range, the TUN and the
// servers stay out whatever they send — and then lets through, of a UDP
// server's packets, only an outgoing handshake:
//
//	(<excluded> ? false : ((udp and <a UDP server>) ? (outbound and <handshake>) : true))
//
// and the raw part captures those handshakes whatever their port, which the
// capture by port would otherwise have to name — taking every packet of the
// tunnel, and of any other program on the same ports, with them. Both shapes
// were checked against WinDivert's own WinDivertHelperEvalFilter: a WireGuard
// or WARP initiation and a QUIC Initial to the server are taken, its data and
// whatever it sends back are not.
//
// The UDP servers must all fit (after tun, at udpServerCost each, under
// ExcludeLimit): one left out would have its tunnel's packets captured by
// port and handed to a profile that passes unknown payloads (vpnPayloads) —
// an error, which api.MaxVPNUDPServers keeps from happening. The servers fill
// what is left, as for ExcludeFilter.
func CaptureFilter(fakeRange netip.Prefix, tun, udpServers, servers []netip.Addr) (filter, handshakes string, err error) {
	var tests []string

	if fakeRange.IsValid() && fakeRange.Addr().Is4() {
		first, last := v4Bounds(fakeRange)
		tests = append(tests,
			"(ip.DstAddr>="+first+" and ip.DstAddr<="+last+")",
			"(ip.SrcAddr>="+first+" and ip.SrcAddr<="+last+")",
		)
	}

	budget := ExcludeLimit
	add := func(list []string, a netip.Addr, src bool) []string {
		a = a.WithZone("") // a scope id has no place in a filter
		field := "ip"
		if a.Is6() {
			field = "ipv6"
		}
		list = append(list, field+".DstAddr="+a.String())
		if src {
			list = append(list, field+".SrcAddr="+a.String())
		}
		return list
	}
	for _, a := range tun {
		if budget <= 0 {
			break
		}
		tests = add(tests, a, true)
		budget--
	}
	var udpTests, udpDst []string
	for _, a := range udpServers {
		if budget < udpServerCost {
			return "", "", fmt.Errorf("%d UDP VPN servers do not fit in the capture filter", len(udpServers))
		}
		udpTests = add(udpTests, a, true)
		udpDst = add(udpDst, a, false)
		budget -= udpServerCost
	}
	for _, a := range servers {
		if budget <= 0 {
			break
		}
		tests = add(tests, a, true)
		budget--
	}

	if len(udpTests) > 0 {
		inner := "((udp and (" + strings.Join(udpTests, " or ") + ")) ? (outbound and (" + handshakeShape + ")) : true)"
		if len(tests) == 0 {
			filter = inner
		} else {
			filter = "(" + strings.Join(tests, " or ") + " ? false : " + inner + ")"
		}
		handshakes = "outbound and udp and (" + strings.Join(udpDst, " or ") + ") and (" + handshakeShape + ")"
		return filter, handshakes, nil
	}
	if len(tests) == 0 {
		return "", "", nil
	}
	return "(" + strings.Join(tests, " or ") + " ? false : true)", "", nil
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
