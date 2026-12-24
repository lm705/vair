// Package leakcheck tries to get a packet out of this machine the way a leak
// would — around the tunnel, from the physical adapter — and sees whether
// anything answers.
//
// It audits the protection on the machine it runs on rather than on the one it
// was designed on. Filters that did not take, another product's rules, a driver
// that reorders the stack, a routing table someone changed: none of them shows
// up in the settings, all of them show up here. The idea is Mullvad's, and so
// is the caution that makes it worth trusting — an answer proves a leak; no
// answer proves the probe did not get out, which is the result we want, and is
// said as exactly that.
package leakcheck

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"time"
)

// Verdicts, as the session panel shows them.
const (
	NotRun   = "not run yet"
	Passed   = "passed"
	Found    = "LEAK — traffic gets out"
	NotApply = "does not apply"
	Cannot   = "could not run"
	NoProbe  = "not available on this system"
)

// Result is one check's answer.
type Result struct {
	Verdict string
	Detail  string // for the log: which adapter, which address
	Note    string // for the panel, when the verdict needs its own; see NoteOf
	At      time.Time
}

// What the session panel says under each verdict: why it came out that way,
// and what would change it. Fixed phrases, so the panel can put them in the
// user's language; adapter names and addresses stay in the log.
var notes = map[string]string{
	NotRun:  "The check runs a few seconds after the connection comes up.",
	Passed:  "Test packets and DNS queries sent from the physical network adapter, around the tunnel, did not get out: the protection holds traffic in.",
	Found:   "A test packet sent from the physical network adapter, around the tunnel, was answered: traffic can leave outside the tunnel. The log names the adapter.",
	Cannot:  "The check could not run; the log says why.",
	NoProbe: "This system has no way to send the test packets.",
}

// The DNS-only halves: a TUN session with leak protection and without the
// kill-switch claims DNS and nothing else, and a DNS query that gets out is a
// leak of its own kind.
const (
	PassedDNS = "DNS queries sent from the physical network adapter, around the tunnel, got no answer: names are looked up only through the tunnel. Other traffic is not held in, because the kill-switch is off."
	FoundDNS  = "A DNS query sent from the physical network adapter, around the tunnel, was answered: names can be looked up outside the tunnel, where the provider sees them. The log names the adapter and the resolver."
)

// Claim is what a session promises to hold in: every packet (a kill-switch,
// or a block of ours standing), or DNS (leak protection in TUN). Every packet
// includes DNS: each block has its own "no DNS outside the tunnel" filter.
type Claim struct{ Traffic, DNS bool }

// Any says whether anything is claimed at all.
func (c Claim) Any() bool { return c.Traffic || c.DNS }

// NoteOf is the panel's line for a result.
func NoteOf(r Result) string {
	if r.Note != "" {
		return r.Note
	}
	return notes[r.Verdict]
}

// leakProbeTargets are where the probes are aimed. The address hardly matters:
// with a TTL of one to three a probe never gets there — on an ordinary network
// the first routers answer "time exceeded" instead, and that answer is the
// leak. They are public anycast resolvers because every network routes to them.
var probeTargets = map[bool]string{false: "1.1.1.1", true: "2606:4700:4700::1111"}

// dnsProbeQuery is a standard query for the A record of example.com — a name
// every resolver answers, so no answer means the question never left.
func dnsProbeQuery() []byte {
	q := []byte{0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(q, uint16(rand.Uint32()))
	for _, label := range []string{"example", "com"} {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

func isULA(ip netip.Addr) bool {
	b := ip.As16()
	return b[0]&0xfe == 0xfc
}
