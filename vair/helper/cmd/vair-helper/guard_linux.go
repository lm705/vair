//go:build linux

package main

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

// The tunnel guard: for as long as a tunnel is up, nothing addressed to the
// tunnel's own prefixes leaves through another interface.
//
// sing-box's auto_redirect answers every DNS query on the machine itself: its
// nat rule rewrites any port-53 packet to the tunnel's DNS address. A program
// that has bound its socket to a physical interface (SO_BINDTODEVICE, open to
// ordinary users since Linux 5.7) keeps that binding through the rewrite, so
// its query — now addressed to 172.19.0.2 — was sent out of the physical
// interface to that network's gateway, in plain text. Measured on the test
// machine: a bound query for a made-up name showed up on the second
// interface's link with or without the kill-switch, and the kill-switch could
// not stop it, because at its hook the packet is indistinguishable from the
// rewritten queries it must let through (the route is looked up again only
// after the output hook).
//
// Postrouting is where the interface is final. A packet for the tunnel's own
// addresses that is about to leave anywhere but the tunnel is never right —
// whatever the settings — so the guard goes up with every tunnel and comes
// down with it, and costs nothing else.
//
// With "IPv6: Blocked" it also keeps IPv6 in (ipv6Block), with the kill-switch
// or without it, and with IPv6 sent around the tunnel the DNS questions over it.
const guardTable = "vair-guard"

// ipv6Block is the part of the guard for "IPv6: Blocked". The tunnel refuses the
// IPv6 that comes into it; this is for what does not: a program bound to a
// physical interface, and the questions to the system's DNS servers, which the
// engine and the system's resolver send themselves, for "system resolver" and
// for local names.
type ipv6Block struct {
	servers     []string // the VPN server's addresses
	cgroup      string   // this helper's, with the engine in it; "" when unknown
	cgroupLevel int
	dnsOnly     bool // Request.HoldIPv6DNS and nothing more (dnsChain)
}

const refuseIPv6 = "reject with icmpv6 type admin-prohibited\n"

// engine lets out what the engine opens.
func (v *ipv6Block) engine() string {
	if v.cgroup == "" {
		return ""
	}
	return fmt.Sprintf("    socket cgroupv2 level %d %q accept\n", v.cgroupLevel, v.cgroup)
}

// dnsChain holds the questions to DNS servers at IPv6 addresses, a router's in
// the local network included, when IPv6 goes around the tunnel.
func (v *ipv6Block) dnsChain(iface string) string {
	return "  chain output {\n    type filter hook output priority 0; policy accept;\n" +
		"    meta nfproto != ipv6 accept\n" + fmt.Sprintf("    oifname { \"lo\", %q } accept\n", iface) + v.engine() +
		"    meta l4proto { tcp, udp } th dport 53 " + refuseIPv6 + "  }\n"
}

// chains refuses all IPv6 but loopback, the tunnel, the local network, the VPN
// server and what the engine opens — a server being tested may have no IPv4
// address — and refuses DNS to the engine too. Refused, not dropped: a program
// goes on to IPv4 at once.
func (v *ipv6Block) chains(iface string, tunNets []string) string {
	accept := func(b *strings.Builder, dst string) { fmt.Fprintf(b, "    ip6 daddr %s accept\n", dst) }
	var b strings.Builder
	for _, c := range []string{"output", "forward"} {
		fmt.Fprintf(&b, "  chain %s {\n    type filter hook %s priority 0; policy accept;\n", c, c)
		b.WriteString("    meta nfproto != ipv6 accept\n    oifname \"lo\" accept\n")
		if iface != "" {
			fmt.Fprintf(&b, "    oifname %q accept\n", iface)
			if c == "forward" {
				fmt.Fprintf(&b, "    iifname %q accept\n", iface)
			}
		}
		accept(&b, "{ ::1, fc00::/7, fe80::/10, ff00::/8 }")
		// Where the engine's own rules send a packet before its route is looked
		// up again (see killSwitchScript).
		for _, raw := range tunNets {
			if _, n, err := net.ParseCIDR(raw); err == nil && n.IP.To4() == nil {
				accept(&b, n.String())
			}
		}
		if c == "output" {
			for _, raw := range v.servers {
				if ip := net.ParseIP(raw); ip != nil && ip.To4() == nil {
					accept(&b, ip.String())
				}
			}
		}
		b.WriteString("    meta l4proto { tcp, udp } th dport 53 " + refuseIPv6)
		if c == "output" {
			b.WriteString(v.engine())
		}
		b.WriteString("    " + refuseIPv6 + "  }\n")
	}
	return b.String()
}

func guardScript(iface string, tunNets []string, v6 *ipv6Block) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", guardTable)
	b.WriteString("  chain postrouting {\n")
	b.WriteString("    type filter hook postrouting priority 0; policy accept;\n")
	b.WriteString("    oifname \"lo\" accept\n")
	if iface != "" {
		fmt.Fprintf(&b, "    oifname %q accept\n", iface)
	}
	for _, raw := range tunNets {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			continue
		}
		if n.IP.To4() != nil {
			fmt.Fprintf(&b, "    ip daddr %s drop\n", n)
		} else {
			fmt.Fprintf(&b, "    ip6 daddr %s drop\n", n)
		}
	}
	b.WriteString("  }\n")
	switch {
	case v6 == nil:
	case v6.dnsOnly:
		b.WriteString(v6.dnsChain(iface))
	default:
		b.WriteString(v6.chains(iface, tunNets))
	}
	b.WriteString("}\n")
	return b.String()
}

// installGuard puts the guard up, replacing any left from before in one
// transaction. v6 is what it does about IPv6, nil when nothing.
func installGuard(iface string, tunNets []string, v6 *ipv6Block) error {
	if len(tunNets) == 0 && v6 == nil {
		return nil
	}
	install := func(v6 *ipv6Block) error {
		return applyNft(fmt.Sprintf("add table inet %s\ndelete table inet %s\n", guardTable, guardTable) + guardScript(iface, tunNets, v6))
	}
	if v6 == nil {
		return install(nil)
	}
	if cg, level, ok := helperCgroup(); ok {
		v6.cgroup, v6.cgroupLevel = cg, level
	}
	err := install(v6)
	if err != nil && v6.cgroup != "" {
		// As in installKillSwitch: an nft without the cgroup match. The server's
		// addresses are in the table; what the engine opens besides is refused.
		v6.cgroup = ""
		err = install(v6)
	}
	return err
}

// removeGuard takes it down; "no such table" is the normal case.
func removeGuard() {
	exec.Command("nft", "delete", "table", "inet", guardTable).Run() //nolint:errcheck
}
