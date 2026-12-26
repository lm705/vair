package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"vair/mobile/internal/server"
	"vair/mobile/internal/settings"
	"vair/mobile/internal/testworld"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// anApp is a UDP port of an app, as the tunnel gives it to sing-box.
type anApp struct {
	out, in chan packet
	once    sync.Once
	done    chan struct{}
}

func newApp() *anApp {
	return &anApp{out: make(chan packet, 2000), in: make(chan packet, 2000), done: make(chan struct{})}
}

func (a *anApp) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	select {
	case p := <-a.out:
		_, err := b.Write(p.Bytes())
		return p.to, err
	case <-a.done:
		return M.Socksaddr{}, io.ErrClosedPipe
	}
}

func (a *anApp) WritePacket(b *buf.Buffer, from M.Socksaddr) error {
	a.in <- packet{b, from}
	return nil
}

func (a *anApp) Close() error                     { a.once.Do(func() { close(a.done) }); return nil }
func (a *anApp) LocalAddr() net.Addr              { return M.Socksaddr{} }
func (a *anApp) SetDeadline(time.Time) error      { return nil }
func (a *anApp) SetReadDeadline(time.Time) error  { return nil }
func (a *anApp) SetWriteDeadline(time.Time) error { return nil }

func (a *anApp) send(to, what string) {
	a.out <- packet{buf.As([]byte(what)), M.ParseSocksaddr(to)}
}

// ask sends a packet and returns the answer to it.
func (a *anApp) ask(to string, within time.Duration) string {
	a.send(to, "hello")
	late := time.After(within)
	for {
		select {
		case p := <-a.in:
			if p.to == M.ParseSocksaddr(to) {
				return string(p.Bytes())
			}
		case <-late:
			return ""
		}
	}
}

// theRules stand for sing-box's: they say which way an address goes, "" for none.
// Each way that is opened has a number, and answers with it.
type theRules struct {
	adapter.Router
	way func(M.Socksaddr) string

	mu    sync.Mutex
	ways  []string
	talks []N.PacketConn
}

func (r *theRules) RoutePacketConnectionEx(ctx context.Context, c N.PacketConn, m adapter.InboundContext, _ N.CloseHandlerFunc) {
	b := buf.NewPacket() // read ahead, to see what it is
	to, err := c.ReadPacket(b)
	if err != nil {
		return
	}
	c = bufio.NewCachedPacketConn(c, b, to)
	out := r.way(m.Destination)
	if out == "" {
		_ = c.Close()
		return
	}
	m.FakeIP = out == "named"
	m.UDPConnect = m.Destination.Port == 11
	if one, ok := common.Cast[*talk](c); !ok {
		c = newPort(ctx, r, c, m, out)
	} else if one.join(c, m, out) {
		return
	}
	r.mu.Lock()
	r.ways = append(r.ways, out)
	r.talks = append(r.talks, c)
	name := fmt.Sprintf("%s %d", out, len(r.ways))
	r.mu.Unlock()
	for {
		b := buf.NewPacket()
		to, err := c.ReadPacket(b)
		b.Release()
		if err != nil || c.WritePacket(buf.As([]byte(name)), to) != nil {
			return
		}
	}
}

// ofAPort is an app that has written to its first address.
func ofAPort(t *testing.T, first string, way func(M.Socksaddr) string) (*anApp, *theRules) {
	a, r := newApp(), &theRules{way: way}
	a.send(first, "hello")
	go r.RoutePacketConnectionEx(t.Context(), a, adapter.InboundContext{Destination: M.ParseSocksaddr(first)}, nil)
	select {
	case p := <-a.in:
		if got := string(p.Bytes()); got != "direct 1" {
			t.Fatal(got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer to the first packet")
	}
	return a, r
}

func byKind(a M.Socksaddr) string {
	switch {
	case a.Port == 9:
		return ""
	case a.Port == 10:
		return "named"
	case a.Addr.IsPrivate():
		return "direct"
	}
	return "proxy"
}

// Each address goes its own way, whatever the port began with, and the addresses
// that go one way see one port.
func TestEachAddressOfAPortGoesItsWay(t *testing.T) {
	a, r := ofAPort(t, "192.168.0.7:1900", byKind)
	for _, x := range []struct{ to, want string }{
		{"203.0.113.9:443", "proxy 2"},
		{"203.0.113.10:443", "proxy 2"},
		{"192.168.0.8:1900", "direct 1"},
		{"192.168.0.7:1900", "direct 1"},
		{"203.0.113.9:443", "proxy 2"},
		{"203.0.113.9:9", ""},
		{"198.18.0.5:10", "named 3"}, // behind a placeholder: alone
		{"198.18.0.6:10", "named 4"},
		{"198.18.0.5:10", "named 3"},
		{"[2001:db8::9]:443", "proxy 5"}, // a socket of the other kind
		{"203.0.113.11:11", "proxy 6"},   // a socket tied to its address: alone
		{"203.0.113.12:11", "proxy 7"},
	} {
		if got := a.ask(x.to, 700*time.Millisecond); got != x.want {
			t.Errorf("%s: %q, not %q", x.to, got, x.want)
		}
	}

	// sing-box is done with the first one: the others go on, and what went its way
	// is judged again.
	_ = r.talks[0].Close()
	for _, x := range []struct{ to, want string }{
		{"203.0.113.10:443", "proxy 2"}, {"192.168.0.8:1900", "direct 8"}, {"192.168.0.7:1900", "direct 8"},
	} {
		if got := a.ask(x.to, time.Second); got != x.want {
			t.Errorf("without the first, %s: %q, not %q", x.to, got, x.want)
		}
	}

	_ = a.Close()
	for i, c := range r.talks {
		if one, _ := common.Cast[*talk](c); one != nil {
			select {
			case <-one.done:
			case <-time.After(2 * time.Second):
				t.Errorf("%s %d is still there without the app", r.ways[i], i+1)
			}
		}
	}
}

// The port is closed with its last conversation.
func TestAPortEndsWithItsLastConversation(t *testing.T) {
	a, r := ofAPort(t, "192.168.0.7:1900", byKind)
	if got := a.ask("203.0.113.9:443", time.Second); got != "proxy 2" {
		t.Fatal(got)
	}
	_ = r.talks[1].Close()
	if got := a.ask("192.168.0.7:1900", time.Second); got != "direct 1" {
		t.Error(got)
	}
	_ = r.talks[0].Close()
	select {
	case <-a.done:
	case <-time.After(time.Second):
		t.Error("the app's port is still held")
	}
}

// An app that writes to a great many addresses gets no more than its share.
func TestAPortWithManyAddresses(t *testing.T) {
	a, r := ofAPort(t, "192.168.0.7:1900", byKind)
	peer := func(i int) string {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 443).String()
	}
	for i := range 1500 {
		if i%50 == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		a.send(peer(i), "hello")
	}
	if got := a.ask(peer(3), 2*time.Second); got != "proxy 2" {
		t.Errorf("among many: %q", got)
	}
	r.mu.Lock()
	if n := len(r.ways); n > 40 {
		t.Errorf("%d ways out for one port: %v", n, r.ways[:40])
	}
	r.mu.Unlock()

	first, _ := common.Cast[*talk](r.talks[0])
	for i := range 2 * talksMost {
		a.send(fmt.Sprintf("198.18.%d.%d:10", i>>8, i&255), "hello")
		if i%50 == 0 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if got := a.ask("198.18.200.1:10", 2*time.Second); got == "" {
		t.Error("no way for one more")
	}
	first.port.mu.Lock()
	defer first.port.mu.Unlock()
	if n := len(first.port.live); n > talksMost {
		t.Errorf("%d conversations", n)
	}
}

// The same with the engines: the server alone can reach the site's address, so an
// answer from it has come through the server.
func TestALocalAddressDoesNotTakeTheSiteAlong(t *testing.T) {
	s := testworld.Server{Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t), Hysteria2: testworld.FreePort(t), Name: echoName, IP: "127.0.0.1", Here: "203.0.113.0/24"}
	s.Run(t)
	echo := testworld.Echo(t)
	here, site := fmt.Sprintf("127.0.0.1:%d", echo), fmt.Sprintf("%s:%d", aSite, echo)
	too := fmt.Sprintf("127.0.0.1:%d", testworld.Echo(t))
	for engine, link := range map[string]string{"xray": s.ShadowsocksLink("test"), "sing-box": s.Hysteria2Link("test")} {
		t.Run(engine, func(t *testing.T) {
			n, err := server.Parse(link)
			if err != nil {
				t.Fatal(err)
			}
			r, _ := connectWith(t, n, Wish{Settings: settings.Settings{}.Full()})
			a := newApp()
			defer a.Close()
			go r.box.Router().RoutePacketConnectionEx(t.Context(), a, adapter.InboundContext{
				Inbound: "tun-in", InboundType: "tun", Source: M.ParseSocksaddr("172.19.0.1:40000"), Destination: M.ParseSocksaddr(here),
			}, nil)
			for _, to := range []string{here, site, here, site, too} {
				if got := a.ask(to, 3*time.Second); got != "hello" {
					t.Errorf("%s: %q", to, got)
				}
			}
			var ways []string
			for _, c := range r.Connections() {
				ways = append(ways, fmt.Sprint(c.To, " directly: ", c.Direct))
			}
			// The second local address shares the socket of the first.
			for to, want := range map[string]bool{here: true, too: true, site: false, "192.0.2.1:9": false} {
				if got := r.Direct("udp", netip.MustParseAddrPort("0.0.0.0:40000"), netip.MustParseAddrPort(to)); got != want {
					t.Errorf("%s directly: %v", to, got)
				}
			}
			if want := []string{site + " directly: false", here + " directly: true"}; !slices.Equal(ways, want) {
				t.Errorf("%q", ways)
			}
		})
	}
}

// With IPv6 blocked the desktop program's rules may tie a socket to the local
// address it began with. Another address of the port must not end up there.
func TestTwoLocalAddressesOverIPv6(t *testing.T) {
	first, second := testworld.FreePort(t), testworld.FreePort(t)
	testworld.EchoAt(t, "::1", first)
	testworld.EchoAt(t, "::1", second)
	ss, hy := serversHere(t)
	for engine, link := range map[string]string{"xray": ss, "sing-box": hy} {
		t.Run(engine, func(t *testing.T) {
			r, _ := connect(t, link)
			one, two := fmt.Sprintf("[::1]:%d", first), fmt.Sprintf("[::1]:%d", second)
			a := appOn(t, r, one)
			for _, to := range []string{one, two, one, two} {
				if got := a.ask(to, 2*time.Second); got != "hello" {
					t.Errorf("%s: %q", to, got)
				}
			}
		})
	}
}
