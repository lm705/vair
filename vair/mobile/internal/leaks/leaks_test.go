package leaks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"vair/mobile/internal/fetch"
	"vair/mobile/internal/testworld"

	mDNS "github.com/miekg/dns"
)

// from dials as one who has this address.
func from(address string) fetch.Dial {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var mine net.Addr = &net.TCPAddr{IP: net.ParseIP(address)}
		if network == "udp" {
			mine = &net.UDPAddr{IP: net.ParseIP(address)}
		}
		return (&net.Dialer{LocalAddr: mine}).DialContext(ctx, network, addr)
	}
}

func notDirect(string, netip.AddrPort, netip.AddrPort) bool { return false }

func TestAnAppIsSeenAtTheServersAddressOrNot(t *testing.T) {
	n, times := 0, 0
	for name, c := range map[string]struct {
		as     func(string) string
		server fetch.Dial
		direct bool
		past   bool
		want   Finding
	}{
		"through the server": {nil, from("127.0.0.1"), false, false, Finding{"", Held, "127.0.0.1", "NL", ""}},
		"around it":          {nil, from("127.0.0.2"), false, false, Finding{"", Leak, "127.0.0.1", "NL", ""}},
		"let by":             {nil, from("127.0.0.2"), true, false, Finding{"", Meant, "127.0.0.1", "NL", ""}},
		"IPv6 let by":        {nil, from("127.0.0.2"), false, true, Finding{"", Meant, "127.0.0.1", "NL", ""}},
		"a server with many addresses": {func(ip string) string {
			if ip == "127.0.0.2" {
				n++
				return fmt.Sprintf("192.0.2.%d", n)
			}
			return ip
		}, from("127.0.0.2"), false, false, Finding{"", Unknown, "127.0.0.1", "NL", Varies}},
		"a server that is silent": {nil, func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no") }, false, false,
			Finding{"", Unknown, "127.0.0.1", "NL", Silent}},
		"a server that says it once": {nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
			if times++; times > 1 {
				return nil, errors.New("no")
			}
			return from("127.0.0.2")(ctx, network, addr)
		}, false, false, Finding{"", Unknown, "127.0.0.1", "NL", Silent}},
		"one network of IPv6": {func(ip string) string {
			return map[string]string{"127.0.0.1": "2001:db8:1:2::5", "127.0.0.2": "2001:db8:1:2:ffff::9"}[ip]
		}, from("127.0.0.2"), false, false, Finding{"", Held, "2001:db8:1:2::5", "NL", ""}},
		"another network of IPv6": {func(ip string) string {
			return map[string]string{"127.0.0.1": "2001:db8:1:3::5", "127.0.0.2": "2001:db8:1:2::5"}[ip]
		}, from("127.0.0.2"), false, false, Finding{"", Leak, "2001:db8:1:3::5", "NL", ""}},
	} {
		var asked netip.AddrPort
		w := Ways{Server: c.server, Direct: func(network string, from, to netip.AddrPort) bool {
			if network != "tcp" || !from.IsValid() {
				t.Errorf("%s: asked of %s %s", name, network, from)
			}
			asked = to
			return c.direct
		}}
		page := testworld.SeenAt(t, "127.0.0.1:0", c.as)
		if got := w.page(t.Context(), page, c.past); got != c.want {
			t.Errorf("%s: %+v", name, got)
		}
		if at := netip.MustParseAddrPort(strings.Trim(page, "htp:/")); asked != at && !c.past {
			t.Errorf("%s: asked of a connection to %s, not %s", name, asked, at)
		}
	}
}

func TestAClosedIPv6IsNoLeak(t *testing.T) {
	defer func(was string) { Page6 = was }(Page6)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	Page6 = "http://" + l.Addr().String() + "/"
	l.Close()
	if got := (Ways{Direct: notDirect}).ipv6(t.Context()); got != (Finding{What: IPv6, Verdict: Shut}) {
		t.Errorf("%+v", got)
	}
}

// silence is a UDP port that takes everything and says nothing.
func silence(t *testing.T) string {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.LocalAddr().String()
}

func TestUDP(t *testing.T) {
	defer func(was []string, wait time.Duration) { STUN, stunWait = was, wait }(STUN, stunWait)
	stunWait = 200 * time.Millisecond
	good, old, silent := testworld.STUNAt(t, "127.0.0.1:0", false), testworld.STUNAt(t, "127.0.0.1:0", true), silence(t)
	for name, c := range map[string]struct {
		stun   []string
		server fetch.Dial
		direct bool
		want   Finding
	}{
		"through the server": {[]string{good}, from("127.0.0.1"), false, Finding{Calls, Held, "127.0.0.1", "", ""}},
		"an older answer":    {[]string{old}, from("127.0.0.1"), false, Finding{Calls, Held, "127.0.0.1", "", ""}},
		"around it":          {[]string{good}, from("127.0.0.2"), false, Finding{Calls, Leak, "127.0.0.1", "", ""}},
		"let by":             {[]string{good}, from("127.0.0.2"), true, Finding{Calls, Meant, "127.0.0.1", "", ""}},
		"no UDP":             {[]string{silent}, from("127.0.0.1"), false, Finding{Calls, Shut, "", "", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			STUN = c.stun
			w := Ways{Server: c.server, Near: netip.MustParseAddr("127.0.0.1"), Direct: func(network string, from, to netip.AddrPort) bool {
				if network != "udp" || from.Port() == 0 || to.String() != c.stun[0] {
					t.Errorf("asked of %s %s %s", network, from, to)
				}
				return c.direct
			}}
			if got := w.calls(t.Context()); got != c.want {
				t.Errorf("%+v", got)
			}
		})
	}
	t.Run("the first is silent", func(t *testing.T) {
		STUN = []string{silent, good}
		if got := (Ways{Server: from("127.0.0.1"), Direct: notDirect}).calls(t.Context()); got.Verdict != Held {
			t.Errorf("%+v", got)
		}
	})
}

func TestAnswersThatAreNone(t *testing.T) {
	asked := make([]byte, 16)
	head := append([]byte{1, 1, 0, 0}, asked...)
	for name, answer := range map[string][]byte{
		"empty": nil, "a question": append([]byte{0, 1, 0, 0}, asked...), "nothing in it": head,
		"cut": append(slices.Clone(head), 0, 0x20, 0, 8, 0, 1), "too short an address": append(slices.Clone(head), 0, 0x20, 0, 8, 0, 1, 0, 0, 1),
		"not to our question": append([]byte{1, 1, 0, 0}, append(slices.Repeat([]byte{7}, 16), 0, 1, 0, 8, 0, 1, 0, 0, 1, 2, 3, 4)...),
		"an odd length":       append(slices.Clone(head), 0x80, 0x22, 0, 1, 'a'),
	} {
		if at := mapped(answer, asked); at.IsValid() {
			t.Errorf("%s: %s", name, at)
		}
	}
}

// dnsThat is a resolver of the phone's that answers so.
func dnsThat(t *testing.T, answer func(name string) (rcode int, ip string)) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mDNS.Server{PacketConn: c, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, q *mDNS.Msg) {
		m := new(mDNS.Msg)
		m.SetReply(q)
		var ip string
		if m.Rcode, ip = answer(q.Question[0].Name); m.Rcode < 0 {
			return
		}
		if ip != "" {
			rr, _ := mDNS.NewRR(q.Question[0].Name + " 1 IN A " + ip)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = s.ActivateAndServe() }()
	was := Resolver
	t.Cleanup(func() { _ = s.Shutdown(); Resolver = was })
	Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", c.LocalAddr().String())
	}}
}

func TestWhoIsAskedForNames(t *testing.T) {
	for name, c := range map[string]struct {
		rcode   int
		ip      string
		private string
		want    Finding
	}{
		"the tunnel":          {mDNS.RcodeSuccess, Answer.String(), "", Finding{What: Names, Verdict: Held}},
		"somebody else":       {mDNS.RcodeNameError, "", "", Finding{What: Names, Verdict: Leak}},
		"one who makes it up": {mDNS.RcodeSuccess, "198.51.100.1", "", Finding{What: Names, Verdict: Leak}},
		"Android's own":       {mDNS.RcodeNameError, "", "dns.example", Finding{What: Names, Verdict: Meant, Address: "dns.example"}},
		"nobody":              {mDNS.RcodeServerFailure, "", "", Finding{What: Names, Verdict: Unknown, Why: Silent}},
	} {
		t.Run(name, func(t *testing.T) {
			dnsThat(t, func(asked string) (int, string) {
				if asked != "abc.invalid." {
					t.Errorf("asked for %s", asked)
				}
				return c.rcode, c.ip
			})
			// With the dot: the computer adds the domains of its network to a name without.
			if got := (Ways{Name: "abc.invalid.", PrivateDNS: c.private}).names(t.Context()); got != c.want {
				t.Errorf("%+v", got)
			}
		})
	}
}

func TestAndroidsOwnBlockIsTakenAtItsWord(t *testing.T) {
	if got := (Ways{Blocked: true, Interface: "lo"}).around(t.Context()); got.Verdict != Held {
		t.Errorf("%+v", got)
	}
	if got := (Ways{}).around(t.Context()); got.Verdict != Unknown {
		t.Errorf("without a network: %+v", got)
	}
}

// Tor is no country, and the window would look for its name.
func TestACountryIsOne(t *testing.T) {
	for said, want := range map[string]string{"NL": "NL", "T1": "", "XX": "XX", "nonsense": "", "": ""} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, "ip=192.0.2.1\nloc=%s\n", said)
		}))
		if _, country, err := see(t.Context(), new(net.Dialer).DialContext, s.URL); err != nil || country != want {
			t.Errorf("%q: %q %v", said, country, err)
		}
		s.Close()
	}
}

// An address of the phone's own needs no word from the server.
func TestTheAddressIsThePhonesOwn(t *testing.T) {
	addr := netip.MustParseAddr
	w := Ways{Own: []netip.Addr{addr("192.0.2.10"), addr("2001:db8:1::10")}}
	silent := func() (netip.Addr, error) { return netip.Addr{}, net.ErrClosed }
	for seen, want := range map[string]Finding{
		"2001:db8:1::77": {Verdict: Leak}, // another one of its own
		"2001:db8:2::10": {Verdict: Unknown, Why: Silent},
		"203.0.113.1":    {Verdict: Unknown, Why: Silent},
	} {
		want.Address = seen
		if got := w.judge(Finding{Address: seen}, false, silent); got != want {
			t.Errorf("%+v", got)
		}
	}
	// A server at home is in the phone's network.
	if got := w.judge(Finding{Address: "2001:db8:1::77"}, false, func() (netip.Addr, error) { return addr("2001:db8:1::5"), nil }); got.Verdict != Held {
		t.Errorf("%+v", got)
	}
}
