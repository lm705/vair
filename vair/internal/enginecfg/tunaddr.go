package enginecfg

import (
	"fmt"
	"net"
	"strings"
)

// The three answers to "what about IPv6", and what each one means in the
// engine's configuration:
//
//	IPv6Blocked  the tunnel claims ::/0 and refuses it, DNS answers A only.
//	             Nothing v6 leaves the machine. Refusing rather than dropping
//	             is deliberate: a browser races v4 and v6 (happy eyeballs) and
//	             falls back at once on a refusal, after a timeout on silence.
//	IPv6Tunnel   the tunnel carries ::/0, DNS prefers A but AAAA is allowed.
//	             Works as far as the server does — see the check after connect.
//	IPv6Direct   the tunnel takes IPv4 only and v6 goes out the physical
//	             interface, with the machine's real address on it. What the
//	             program did before this setting existed.
const (
	IPv6Blocked = "blocked"
	IPv6Tunnel  = "tunnel"
	IPv6Direct  = "direct"
)

// IPv6TunAddress is the tunnel's own v6 address. Unique-local (fc00::/7), so
// it cannot collide with anything routable, and a /126 for the same reason the
// v4 side uses a /30: the interface needs an address, not a network.
// tunAddress4 is the tunnel interface's own address, and tunSubnet4 the /30 it
// lives in. The peer address in that /30 — 172.19.0.2 — belongs to nobody: it
// exists because an interface needs a subnet, and no program answers on it.
//
// Which matters because Windows hands it to applications as the gateway. A
// program looking for its router (NAT-PMP on 5351, and anything else that asks
// the gateway a question) then sends packets that come back through the tunnel
// they were sent into, forever. See the reject rule in singboxRules.
const (
	tunAddress4    = "172.19.0.1/30"
	IPv6TunAddress = "fdfe:dcba:9876::1/126"
)

// IsTunAddress reports whether an address is the one the tunnel's interface has.
func IsTunAddress(ip net.IP) bool {
	for _, prefix := range []string{tunAddress4, IPv6TunAddress} {
		if own, _, err := net.ParseCIDR(prefix); err == nil && own.Equal(ip) {
			return true
		}
	}
	return false
}

// tunSelfAddresses lists the addresses inside the tunnel's own prefixes that
// anything can actually be sent to: the interface itself and the peer address
// the platform derives from it (address + 1) and hands out as the gateway.
//
// Each on its own, never the prefix they sit in. The prefix would be shorter to
// write and wrong to use: on Linux sing-tun registers that same peer address
// with systemd-resolved as the resolver for "~.", so refusing the whole /30
// refuses every name lookup on the machine along with the loop.
func tunSelfAddresses() []string {
	out := make([]string, 0, 4)
	for _, prefix := range []string{tunAddress4, IPv6TunAddress} {
		ip, _, err := net.ParseCIDR(prefix)
		if err != nil {
			continue
		}
		bits := "/32"
		if ip.To4() == nil {
			bits = "/128"
		}
		out = append(out, ip.String()+bits)
		if peer := nextIP(ip); peer != nil {
			out = append(out, peer.String()+bits)
		}
	}
	return out
}

// tunReverseNames are the reverse-lookup names of the tunnel's own addresses and
// the zones of the placeholder ones (FakeIP).
var tunReverseNames = func() []string {
	names := []string{"18.198.in-addr.arpa", "19.198.in-addr.arpa", // 198.18.0.0/15
		"0.0.0.c.f.ip6.arpa", "1.0.0.c.f.ip6.arpa", "2.0.0.c.f.ip6.arpa", "3.0.0.c.f.ip6.arpa"} // IPv6FakeRange
	for _, prefix := range tunSelfAddresses() {
		if ip, _, err := net.ParseCIDR(prefix); err == nil {
			names = append(names, ReverseName(ip))
		}
	}
	return names
}()

// ReverseName is the name a reverse lookup of an address asks for.
func ReverseName(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", v4[3], v4[2], v4[1], v4[0])
	}
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i := len(ip) - 1; i >= 0; i-- {
		b.WriteByte(hex[ip[i]&0x0f])
		b.WriteByte('.')
		b.WriteByte(hex[ip[i]>>4])
		b.WriteByte('.')
	}
	return b.String() + "ip6.arpa"
}

// nextIP returns the address one above ip, or nil if it wrapped.
func nextIP(ip net.IP) net.IP {
	out := make(net.IP, len(ip))
	copy(out, ip)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			return out
		}
	}
	return nil
}

// dnsStrategy is what the DNS block answers with. ipv4_only is not used
// for the bootstrap server — the address of a v6-only VPN server has to be
// resolvable whatever this setting says, or the tunnel cannot be built at all.
func (o *Options) dnsStrategy() string {
	if o.IPv6 == IPv6Tunnel {
		return "prefer_ipv4"
	}
	return "ipv4_only"
}

// xrayDirectStrategy is how xray resolves the destinations it sends out
// directly. In proxy mode this is the only half of the IPv6 choice that has
// anywhere to apply: there is no tunnel to hold a route, and traffic that
// ignores the system proxy was never ours to route. ForceIPv4 asks for A records
// and gives up on a name that has none, where UseIPv4 would hand the name to the
// system and go out over IPv6 after all; UseIP takes whatever the resolver gives.
func (o *Options) xrayDirectStrategy() string {
	if o.IPv6 == IPv6Blocked {
		return "ForceIPv4"
	}
	return "UseIP"
}

// localIPv6 are the IPv6 addresses of this computer and its local network, which
// no choice of the IPv6 setting is about.
var localIPv6 = []string{"::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}

// xrayDirectSettings are the settings of xray's direct outbound. While IPv6 is
// blocked it opens nothing over IPv6 but the local network, whichever rule sent
// the connection there. The outbound judges every datagram of a UDP session,
// where the routing sees only the first one's address.
func (o *Options) xrayDirectSettings() map[string]interface{} {
	if o.IPv6 != IPv6Blocked {
		return map[string]interface{}{}
	}
	return map[string]interface{}{"firewall": []interface{}{
		map[string]interface{}{"action": "allow", "ip": localIPv6},
		map[string]interface{}{"action": "block", "ip": []string{"::/0"}, "delay": 0},
	}}
}

// refusePublicIPv6Xray is refusePublicIPv6 for xray's routing, in the same place.
// The ranges are the ones addresses on the internet come from, NAT64's included:
// xray has no "not private" for a rule.
func refusePublicIPv6Xray() map[string]interface{} {
	return map[string]interface{}{"type": "field", "ip": []string{"2000::/3", "64:ff9b::/96"}, "outboundTag": "block"}
}
