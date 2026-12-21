//go:build linux

package main

import (
	"fmt"
	"net"
	"strings"

	"vair/helper/zapret"
)

// The firewall side of the Linux DPI engine. On Windows winws2 captures with
// WinDivert and the exclusion rides in its --wf-raw-filter; on Linux nfqws2
// reads an nfqueue, and it is nftables that decides WHAT reaches that queue and
// keeps nfqws2's own re-injected packets out. This is the Linux twin of
// zapret.ExcludeFilter, expressed as an nft table rather than a WinDivert
// filter.
//
// dpiNftScript is pure so it can be tested off a Linux host; installing and
// removing it (the nft calls) is in dpi_nft_linux.go.

// dpiNftTable is ours alone, separate from the kill-switch table. Replaced, not
// added to, and torn down when the engine stops.
const dpiNftTable = "vair_dpi"

// dpiQueuePackets is how many outgoing packets of a connection go to the
// engine. The strategies act on the first data a connection sends — the
// presets cut Lua off after the tenth data packet, Auto after 32 KB — and
// everything after that only cost a trip through user space: the ACKs of a
// download went through nfqws2 one by one, some 15% of a core at 10 MB/s.
// zapret's own nftables rules limit it the same way (connbytes). The incoming
// chain needs no limit: it only takes SYN-ACK, FIN and RST.
const dpiQueuePackets = 20

// tunIfacePattern matches, in an nft rule, the TUN interface the app names
// (vair, vair0, …; validate's ifaceName).
const tunIfacePattern = "vair*"

// dpiFwmark is the bit nfqws2 sets on the packets it re-injects (--fwmark), so
// the queue rule can let them past instead of queueing them forever. zapret's
// own default, kept so there is no surprise for anyone who knows it.
const dpiFwmark = 0x40000000

// dpiNftScript builds the nft table that sends the engine's target traffic to
// nfqueue `queue`. Everything else is accepted — this table only steers, it does
// not block. The order matters: nfqws2's re-injected packets (carrying the mark)
// and loopback leave first, then the addresses that must not be touched (the
// fakeip range, the VPN servers), and only then is the rest of the TCP/UDP
// traffic on the capture ports queued, with `bypass` so a stopped nfqws2 fails
// open rather than cutting the network.
//
// A second chain hands nfqws2 the incoming packets that open, refuse or close a
// connection on those ports — SYN-ACK, RST, FIN — and nothing else, which is
// what winws2's WinDivert filter captures on its own on Windows. They keep
// nfqws2's connection tracking right, and they are how the "circular"
// orchestrator sees a DPI reset; the data of the downloads stays out.
//
// The UDP VPN servers (hs) get rules of their own ahead of the capture by
// port: of what goes to them, only a packet of their handshake's shape is
// queued — whenever it comes, since WireGuard renews its keys every two
// minutes on the same flow — and the rest is accepted, so the tunnel's packets
// never pass through the engine (the Linux twin of zapret.CaptureFilter).
func dpiNftScript(queue int, mark uint32, excludeV4, excludeV6 []string, tcpPorts, udpPorts []zapret.PortRange, hs dpiHandshakes) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", dpiNftTable)
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority mangle; policy accept;\n")
	fmt.Fprintf(&b, "    meta mark and 0x%08x == 0x%08x accept\n", mark, mark)
	b.WriteString("    oifname \"lo\" accept\n")
	// The tunnel's own packets: a program's connection on its way into the TUN
	// (and, in the hybrid mode, the VPN engine's own connection to its server).
	// The engine's stack behind the TUN is not the server — it takes a fake the
	// server would drop for data — and the same connection leaves the machine
	// again from the real adapter, where it is acted on (api.TUNPrefix4).
	fmt.Fprintf(&b, "    oifname %q accept\n", tunIfacePattern)

	for _, fam := range []struct {
		nftIP  string
		cidrs  []string
		isFour bool
	}{
		{"ip", excludeV4, true},
		{"ip6", excludeV6, false},
	} {
		var ok []string
		for _, raw := range fam.cidrs {
			if validIP(raw, fam.isFour) {
				ok = append(ok, raw)
			}
		}
		if len(ok) > 0 {
			fmt.Fprintf(&b, "    %s daddr { %s } accept\n", fam.nftIP, strings.Join(ok, ", "))
		}
	}

	hsPorts := portSet(hs.Ports, nil)
	for _, fam := range []struct {
		nftIP  string
		addrs  []string
		isFour bool
	}{
		{"ip", hs.V4, true},
		{"ip6", hs.V6, false},
	} {
		var ok []string
		for _, raw := range fam.addrs {
			if validIP(raw, fam.isFour) && !strings.Contains(raw, "/") {
				ok = append(ok, raw)
			}
		}
		if len(ok) == 0 {
			continue
		}
		to := fmt.Sprintf("%s daddr { %s }", fam.nftIP, strings.Join(ok, ", "))
		if hsPorts != "" {
			for _, shape := range handshakeShapes {
				fmt.Fprintf(&b, "    %s udp dport %s %s queue num %d bypass\n", to, hsPorts, shape, queue)
			}
		}
		fmt.Fprintf(&b, "    %s meta l4proto udp accept\n", to)
	}

	if ports := portSet(tcpPorts, zapret.Ports(80, 443)); ports != "" {
		fmt.Fprintf(&b, "    tcp dport %s ct original packets 1-%d queue num %d bypass\n", ports, dpiQueuePackets, queue)
	}
	if ports := portSet(udpPorts, zapret.Ports(443)); ports != "" {
		fmt.Fprintf(&b, "    udp dport %s ct original packets 1-%d queue num %d bypass\n", ports, dpiQueuePackets, queue)
	}
	b.WriteString("  }\n")

	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority mangle; policy accept;\n")
	b.WriteString("    iifname \"lo\" accept\n")
	fmt.Fprintf(&b, "    iifname %q accept\n", tunIfacePattern)
	for _, fam := range []struct {
		nftIP  string
		cidrs  []string
		isFour bool
	}{
		{"ip", excludeV4, true},
		{"ip6", excludeV6, false},
	} {
		var ok []string
		for _, raw := range fam.cidrs {
			if validIP(raw, fam.isFour) {
				ok = append(ok, raw)
			}
		}
		if len(ok) > 0 {
			fmt.Fprintf(&b, "    %s saddr { %s } accept\n", fam.nftIP, strings.Join(ok, ", "))
		}
	}
	if ports := portSet(tcpPorts, zapret.Ports(80, 443)); ports != "" {
		fmt.Fprintf(&b, "    tcp sport %s tcp flags & (syn | ack) == syn | ack queue num %d bypass\n", ports, queue)
		fmt.Fprintf(&b, "    tcp sport %s tcp flags & (fin | rst) != 0 queue num %d bypass\n", ports, queue)
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

// dpiHandshakes are the UDP VPN servers, whose handshake alone the engine
// takes: their addresses by family and their ports.
type dpiHandshakes struct {
	V4, V6 []string
	Ports  []zapret.PortRange
}

// handshakeShapes are the UDP VPN servers' handshakes as nft matches them —
// the same shapes as zapret's WinDivert filter (handshakeShape): a WireGuard
// initiation, 148 bytes of message type 1 (the reserved bytes after it, which
// Cloudflare WARP fills, are not tested), and a QUIC Initial, a long header
// with the fixed bit in a datagram of at least 1200 bytes. "udp length" counts
// the 8-byte UDP header; @th,64,8 is the first byte after it.
var handshakeShapes = []string{
	"udp length 156 @th,64,8 0x01",
	"udp length >= 1208 @th,64,8 & 0xc0 == 0xc0",
}

// validIP accepts an IP or CIDR of the asked family; the second pair of eyes on
// a list the caller already built.
func validIP(raw string, wantFour bool) bool {
	if ip, _, err := net.ParseCIDR(raw); err == nil {
		return (ip.To4() != nil) == wantFour
	}
	if ip := net.ParseIP(raw); ip != nil {
		return (ip.To4() != nil) == wantFour
	}
	return false
}

// portSet renders a sorted nft port expression — "{ 80, 443, 50000-50100 }", or
// "443" for a single port — merged and de-duplicated; def fills in when the list
// is empty.
func portSet(ports, def []zapret.PortRange) string {
	if len(ports) == 0 {
		ports = def
	}
	var ok []zapret.PortRange
	for _, r := range ports {
		if r.Lo >= 1 && r.Hi <= 65535 && r.Lo <= r.Hi {
			ok = append(ok, r)
		}
	}
	rs := zapret.MergePorts(ok)
	if len(rs) == 0 {
		return ""
	}
	if len(rs) == 1 {
		return rs[0].String()
	}
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.String()
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}
