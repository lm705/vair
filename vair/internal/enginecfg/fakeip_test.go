package enginecfg

import (
	"net/netip"
	"testing"
)

const oldFakesRefusal = `{"action":"reject","ip_cidr":["198.18.0.0/15","fc00::/18"],"no_drop":true}`

// Every session hands out placeholders of its own: the parts are inside the
// range, do not overlap, and only the seventeenth session has the first one's.
func TestEverySessionHasItsOwnPlaceholders(t *testing.T) {
	for _, whole := range []string{IPv4FakeRange, IPv6FakeRange} {
		all := netip.MustParsePrefix(whole)
		var parts []netip.Prefix
		for i := range uint32(16) {
			part := netip.MustParsePrefix((&Session{FakeIPPart: 1000 + i}).fakeIPPart(whole))
			if part != part.Masked() || part.Bits() != all.Bits()+4 || !all.Contains(part.Addr()) {
				t.Errorf("%s is not a sixteenth of %s", part, all)
			}
			for _, p := range parts {
				if p.Overlaps(part) {
					t.Errorf("%s and %s have addresses in common", p, part)
				}
			}
			parts = append(parts, part)
		}
		if again := (&Session{FakeIPPart: 1016}).fakeIPPart(whole); again != parts[0].String() {
			t.Errorf("after sixteen sessions %s, want %s", again, parts[0])
		}
	}
}

// Where the DNS answers with placeholders, those of the sessions before are
// refused by the first rule after the sniffing; where it does not, there is
// neither. Before the sniffing Windows would send the next packets to such an
// address out by the network card.
func TestOldPlaceholdersAreRefusedFirst(t *testing.T) {
	for _, ipv6 := range []string{IPv6Tunnel, IPv6Blocked, IPv6Direct} {
		everyTunnel(t, ipv6, func(name, server string, s *Session, cfg map[string]interface{}) {
			var pool map[string]interface{}
			for _, raw := range cfg["dns"].(map[string]interface{})["servers"].([]interface{}) {
				if m := raw.(map[string]interface{}); m["type"] == "fakeip" {
					pool = m
				}
			}
			rules := cfg["route"].(map[string]interface{})["rules"].([]interface{})
			refused := 0
			for _, r := range rules {
				if e26ToJSON(r) == oldFakesRefusal {
					refused++
				}
			}
			if pool == nil {
				if refused != 0 {
					t.Errorf("%s: no placeholders, yet the range is refused", name)
				}
				return
			}
			// Only the VPN server's own address may come before the sniffing.
			first := rules
			if e26ToJSON(first[0]) == `{"ip_cidr":`+server+`,"outbound":"direct"}` {
				first = first[1:]
			}
			if refused != 1 || e26ToJSON(first[0]) != `{"action":"sniff"}` || e26ToJSON(first[1]) != oldFakesRefusal {
				t.Errorf("%s: refused by %d rules, the first are %s, %s", name, refused, e26ToJSON(first[0]), e26ToJSON(first[1]))
			}
			if pool["inet4_range"] != s.fakeIPPart(IPv4FakeRange) {
				t.Errorf("%s: hands out %v", name, pool["inet4_range"])
			}
			if v6, has := pool["inet6_range"]; has != (ipv6 == IPv6Tunnel) || has && v6 != s.fakeIPPart(IPv6FakeRange) {
				t.Errorf("%s: IPv6 %s hands out %v", name, ipv6, v6)
			}
		})
	}
}
