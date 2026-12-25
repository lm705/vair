package enginecfg

import "net/netip"

// FakeIP: the names of the sites behind the tunnel are answered with
// placeholder addresses, and sing-box knows which name each stands for. It
// learns that anew every time it starts, which is every connection and every
// switch AUTO makes.

const (
	// IPv4FakeRange is the FakeIP pool for A answers: addresses set aside for
	// tests between networks, which no site has.
	IPv4FakeRange = "198.18.0.0/15"
	// IPv6FakeRange is the one for AAAA answers, from the unique-local space.
	// Only used when v6 is in the tunnel: a fake address the tunnel does not
	// route is an address nothing can connect to.
	IPv6FakeRange = "fc00::/18"
)

// fakeIPTTL is how long a placeholder answer may be kept, in seconds.
//
// An answer is worth nothing once the engine that gave it has ended, and the
// default ten minutes kept it long past that. Browsers drop theirs when the
// adapter changes; the rest ask again within seconds and are refused until then
// (refuseOldFakes). The lookups it costs are answered by the engine itself, on
// this machine.
//
// Not by keeping the table on disk across sessions, which sing-box can do:
// that file would be a list of the sites visited.
const fakeIPTTL = 5

// fakeIPPartBits: each of the ranges is divided in 16. A part of the IPv4 one has
// room for 8189 names, after which the oldest give way.
const fakeIPPartBits = 4

// fakeIPPart is the part of a range that the session hands out. Neighbouring
// sessions have different ones (FakeIPPart), so that an address from the last
// one does not stand for another name in this one: a program that had kept it
// was connected to a site it had not asked for, and one on "Apps without VPN"
// around the tunnel, to a site another program had opened through it.
func (s *Session) fakeIPPart(whole string) string {
	p := netip.MustParsePrefix(whole)
	bits := p.Bits() + fakeIPPartBits
	b := p.Addr().AsSlice()
	for i := range fakeIPPartBits {
		if s.FakeIPPart>>i&1 == 1 {
			at := bits - 1 - i
			b[at/8] |= 0x80 >> (at % 8)
		}
	}
	addr, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(addr, bits).String()
}

// answersFakes reports whether the session's DNS gives placeholders. The modes
// that send everything out directly but their lists do without them.
func (s *Session) answersFakes() bool {
	switch s.Mode {
	case "only_blocked", "only_blocked_cn", "only_selected":
		return false
	}
	return s.LeakProtection && s.FakeIP
}

// refuseOldFakes refuses the placeholders of the sessions before this one, so
// that the program asks again. Its own have become names by the time the rules
// are read. Ahead of every rule that sends something somewhere, a program's or
// the local network's too.
//
// But after the sniffing, which takes the connection first. Refused before that,
// Windows tries for two seconds more and then takes the way through the tunnel
// for a dead one: the next packets to that address left by the network card,
// past the kill-switch, which had let the connection into the tunnel.
//
// Refused every time: after fifty in half a minute sing-box would go silent, and
// the program wait.
func refuseOldFakes() map[string]interface{} {
	return map[string]interface{}{
		"ip_cidr": []string{IPv4FakeRange, IPv6FakeRange},
		"action":  "reject",
		"no_drop": true,
	}
}
