// Package leaks looks for what gets out of the phone around the VPN. It does what
// an app does: a socket of Vair's own goes into the tunnel like any other, unless
// the system is asked to let it past. What a site sees behind it is compared with
// what the same site sees when it is asked through the server and in no other way.
//
// Nothing is asked for before the user wants to know.
package leaks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"vair/mobile/internal/fetch"
)

// What is looked at, in the order it is shown in.
const (
	Sites  = "sites"  // the address a site sees
	Calls  = "calls"  // the one it sees over UDP, which calls and games use
	IPv6   = "ipv6"   // the IPv6 address it sees
	Names  = "names"  // who the phone asks for the names of the sites
	Around = "around" // whether an app that wants to can leave the tunnel
)

// What comes of it.
const (
	Held    = "held"    // it goes through the VPN, or for Around: the system refuses
	Shut    = "shut"    // it goes nowhere
	Meant   = "meant"   // it goes around the VPN because the user has set it so
	Open    = "open"    // for Around: an app can
	Leak    = "leak"    // it goes around the VPN and should not
	Unknown = "unknown" // it could not be found out, and Why says why
)

// Why something could not be found out.
const (
	Silent = "silent" // there was no answer
	Varies = "varies" // the server has several addresses
)

// Finding is what came of one of them.
type Finding struct {
	What    string `json:"what"`
	Verdict string `json:"verdict"`
	Address string `json:"address,omitempty"` // that was seen; for Names who is asked, when it is not Vair
	Country string `json:"country,omitempty"` // of the address, by its code
	Why     string `json:"why,omitempty"`
}

// Ways are how the phone can ask, and what is known of its settings.
type Ways struct {
	Server fetch.Dial // through the server and in no other way

	// Direct says whether the tunnel has let a connection of ours by. One it does
	// not know was not let by.
	Direct func(network string, from, to netip.AddrPort) bool

	Name       string       // one that the DNS of the tunnel answers for with Answer, and nobody else
	PrivateDNS string       // the server the user has given Android for all names
	PastIPv6   bool         // the user lets IPv6 go around
	Near       netip.Addr   // something in the local network, if there is one
	Interface  string       // of the network under the tunnel
	Blocked    bool         // Android itself refuses connections without the VPN
	Own        []netip.Addr // of the phone in the networks it is on
}

// Answer is the address of Ways.Name, one that is nobody's.
var Answer = netip.MustParseAddr("192.0.2.53")

// Resolver is who the apps ask for names. The tests have their own.
var Resolver = net.DefaultResolver

const (
	askTime = 8 * time.Second // for one question

	// A server with several addresses shows one or another of them. After so many
	// answers with one and the same it has no other.
	askTimes = 5
)

// Check looks at everything at one time.
func Check(ctx context.Context, w Ways) []Finding {
	looks := []func(context.Context) Finding{w.sites, w.calls, w.ipv6, w.names, w.around}
	found := make([]Finding, len(looks))
	var all sync.WaitGroup
	for i, look := range looks {
		all.Go(func() { found[i] = look(ctx) })
	}
	all.Wait()
	return found
}

// judge says what it means that an app was seen at an address. seen asks for the
// address that is seen through the server.
func (w Ways) judge(f Finding, direct bool, seen func() (netip.Addr, error)) Finding {
	if direct {
		f.Verdict = Meant
		return f
	}
	was, _ := netip.ParseAddr(f.Address)
	others := map[netip.Addr]bool{}
	answers := 0
	for range askTimes {
		at, err := seen()
		if err != nil {
			break
		}
		answers++
		if same(at, was) {
			f.Verdict = Held
			return f
		}
		others[at] = true
	}
	mine := slices.ContainsFunc(w.Own, func(a netip.Addr) bool { return same(a, was) })
	switch {
	case mine, len(others) == 1 && answers == askTimes:
		f.Verdict = Leak
	case len(others) < 2:
		f.Verdict, f.Why = Unknown, Silent
	default:
		f.Verdict, f.Why = Unknown, Varies
	}
	return f
}

// same says whether two addresses are of one machine. One with IPv6 has a whole
// /64 and may take another address of it for every connection.
func same(a, b netip.Addr) bool {
	if a.Is6() && b.Is6() {
		x, _ := a.Prefix(64)
		return x.Contains(b)
	}
	return a == b
}

// names asks the system for a name only the tunnel's DNS knows, as an app would.
func (w Ways) names(ctx context.Context) Finding {
	f := Finding{What: Names}
	ctx, cancel := context.WithTimeout(ctx, askTime)
	defer cancel()
	ips, err := Resolver.LookupNetIP(ctx, "ip4", w.Name)
	var none *net.DNSError
	switch {
	case err == nil && len(ips) > 0 && ips[0].Unmap() == Answer:
		f.Verdict = Held
	case err != nil && (!errors.As(err, &none) || !none.IsNotFound):
		f.Verdict, f.Why = Unknown, Silent
	case w.PrivateDNS != "":
		f.Verdict, f.Address = Meant, w.PrivateDNS
	default:
		f.Verdict = Leak // somebody else has answered
	}
	return f
}

// around tries what an app can do that does not want the VPN: a socket tied to the
// interface under it. Android treats Vair as it does the others, but for its own
// block of connections without the VPN, which leaves Vair out and them not.
func (w Ways) around(ctx context.Context) Finding {
	f := Finding{What: Around, Verdict: Held}
	if w.Blocked {
		return f
	}
	if w.Interface == "" {
		f.Verdict, f.Why = Unknown, Silent
		return f
	}
	tries := make(chan string, len(beyond))
	for _, to := range beyond {
		go func() { tries <- leave(ctx, w.Interface, to) }()
	}
	refused := 0
	for range beyond {
		switch <-tries {
		case Open:
			f.Verdict = Open
			return f
		case Held:
			refused++
		}
	}
	if refused < len(beyond) {
		f.Verdict, f.Why = Unknown, Silent
	}
	return f
}

// beyond is where the packets of around are sent to. They never get there: the
// first routers on the way return them.
var beyond = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}
