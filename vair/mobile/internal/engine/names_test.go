package engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"vair/internal/enginecfg"
	"vair/mobile/internal/server"
	"vair/mobile/internal/settings"
	"vair/mobile/internal/testworld"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

const theResolver = "172.19.0.2:53"

// appOn is a UDP port of an app on the tunnel, that writes to one address.
func appOn(t *testing.T, r *Running, to string) *anApp {
	a := newApp()
	t.Cleanup(func() { a.Close() })
	go r.box.Router().RoutePacketConnectionEx(t.Context(), a, adapter.InboundContext{
		Inbound: "tun-in", InboundType: "tun", Source: M.ParseSocksaddr("172.19.0.1:40000"), Destination: M.ParseSocksaddr(to),
	}, nil)
	return a
}

// told is the address the tunnel tells an app for a name.
func told(t *testing.T, r *Running, name string) netip.Addr {
	t.Helper()
	q, err := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	a := appOn(t, r, theResolver)
	a.out <- packet{buf.As(q), M.ParseSocksaddr(theResolver)}
	select {
	case p := <-a.in:
		var m dns.Msg
		if err := m.Unpack(p.Bytes()); err != nil || len(m.Answer) != 1 {
			t.Fatalf("%s: %v %v", name, err, m.Answer)
		}
		address, _ := netip.AddrFromSlice(m.Answer[0].(*dns.A).A)
		return address.Unmap()
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: no answer", name)
	}
	return netip.Addr{}
}

// An app goes on with the address it was told, when the server is changed, or what
// becomes of IPv6: it leads to the same site, and other sites get other addresses.
func TestAnAddressOutlivesTheServer(t *testing.T) {
	echo := testworld.Echo(t)
	ss, hy := serversHere(t)
	names := NewNames()
	var first netip.Addr
	throughVPN := settings.Settings{IPv6: enginecfg.IPv6Tunnel}.Full()
	for i, c := range []struct {
		link string
		set  settings.Settings
	}{{ss, usual.Settings}, {hy, usual.Settings}, {ss, throughVPN}, {hy, usual.Settings}, {hy, throughVPN}} {
		n, err := server.Parse(c.link)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := connectAfter(t, n, Wish{Settings: c.set}, names)
		if i == 0 {
			first = told(t, r, echoName)
		}
		for j := range 3 {
			if a := told(t, r, fmt.Sprintf("other%d-%d.example", i, j)); a == first || !a.Is4() {
				t.Errorf("connection %d: another site at %v", i, a)
			}
		}
		at := netip.AddrPortFrom(first, uint16(echo)).String()
		if got := appOn(t, r, at).ask(at, 3*time.Second); got != "hello" {
			t.Errorf("connection %d: the address of before answers %q", i, got)
		}
		if again := told(t, r, echoName); again != first {
			t.Errorf("connection %d: the site has moved from %v to %v", i, first, again)
		}
		r.Close()
	}

	// Forgotten, the address leads nowhere, and not to another site.
	names.Forget()
	n, _ := server.Parse(ss)
	r, _ := connectAfter(t, n, usual, names)
	if a := told(t, r, "another.example"); a == first {
		t.Errorf("another site at the address of before")
	}
	at := netip.AddrPortFrom(first, uint16(echo)).String()
	if got := appOn(t, r, at).ask(at, time.Second); got != "" {
		t.Errorf("a forgotten name answers %q", got)
	}
}

// Every engine has the whole range to give addresses from, whatever a desktop's
// would take.
func TestPlaceholdersAreOfTheWholeRange(t *testing.T) {
	ss, hy := serversHere(t)
	for _, text := range []string{ss, hy} {
		n, err := server.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		for ipv6, six := range map[string]string{enginecfg.IPv6Blocked: "", enginecfg.IPv6Tunnel: enginecfg.IPv6FakeRange} {
			box, _, err := configs(n, Wish{Settings: settings.Settings{IPv6: ipv6}.Full()}, true)
			if err != nil {
				t.Fatal(err)
			}
			var c struct {
				DNS struct {
					Servers []struct {
						Type string
						V4   string `json:"inet4_range"`
						V6   string `json:"inet6_range"`
					}
				}
			}
			if err := json.Unmarshal(box, &c); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, s := range c.DNS.Servers {
				if s.Type != "fakeip" {
					continue
				}
				found = true
				if s.V4 != enginecfg.IPv4FakeRange || s.V6 != six {
					t.Errorf("%s, IPv6 %q: placeholders of %q and %q", enginecfg.EngineForNode(n), ipv6, s.V4, s.V6)
				}
			}
			if !found {
				t.Errorf("%s, IPv6 %q: no placeholders", enginecfg.EngineForNode(n), ipv6)
			}
		}
	}
}
