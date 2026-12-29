package directudp

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/internal/osutil"
)

// engine is an engine as the relay sees one: two listeners, and rules that send
// a socket to the relay or to the VPN by its first datagram.
type engine struct {
	t      *testing.T
	relay  *Relay
	direct func(to string) bool

	mu   sync.Mutex
	own  map[string]int      // datagrams sent out directly, by address and content
	from map[string]struct{} // the associations they came by
	vpn  map[string]int
	// silent: the relay is not given the log.
	silent  bool
	numbers int // for its sessions, and for the sockets
	// tunnel has its sessions by where they come from; signs counts what the relay has
	// sent from a port itself, which does not arrive when the engine is deaf.
	tunnel map[string]*tunneled
	signs  int
	deaf   bool
	// sockets is the system's table; paths are of the programs that can be told.
	sockets []osutil.UDPHolder
	paths   map[uint32]string
}

func newEngine(t *testing.T, direct func(string) bool) *engine {
	e := &engine{t: t, direct: direct, own: map[string]int{}, vpn: map[string]int{}, from: map[string]struct{}{}, tunnel: map[string]*tunneled{}}
	r, err := Listen(Config{User: "u", Pass: "p",
		Own:  e.listen(e.sendOut),
		Look: e.listen(e.route),
		Kind: func(user string) (Kind, bool) { k, ok := kinds[user]; return k, ok },
		Sockets: func(ports map[uint16]bool) (out []osutil.UDPHolder, _ error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			for _, h := range e.sockets {
				if ports[h.Local.Port()] {
					out = append(out, h)
				}
			}
			return out, nil
		},
		Program:  func(h osutil.UDPHolder) string { e.mu.Lock(); defer e.mu.Unlock(); return e.paths[h.PID] },
		SendFrom: e.sendFrom,
		Logf:     func(level, format string, args ...interface{}) { t.Logf(level+": "+format, args...) }})
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.relay = r
	e.mu.Unlock()
	t.Cleanup(r.Close)
	return e
}

// listen serves UDP associations; each gives every datagram to take, with a way
// back and a place for take to keep something in.
func (e *engine) listen(take func(state *any, name string, datagram []byte, back func([]byte))) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				u, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				e.says("[7 0ms] inbound/socks[udp-own]: inbound connection from " + c.RemoteAddr().String())
				// The listener's half of the handshake is the relay's own.
				g := &Relay{cfg: Config{User: "u", Pass: "p"}}
				if _, err := g.greet(c, u.LocalAddr().(*net.UDPAddr).Port); err != nil {
					e.t.Error(err)
				}
				go func() {
					var state any
					b := make([]byte, maxDatagram)
					for {
						n, from, err := u.ReadFromUDPAddrPort(b)
						if err != nil {
							return
						}
						take(&state, u.LocalAddr().String(), append([]byte(nil), b[:n]...), func(d []byte) { u.WriteToUDPAddrPort(d, from) }) //nolint:errcheck
					}
				}()
				io.Copy(io.Discard, c) //nolint:errcheck
				u.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func name(datagram []byte) string {
	to, payload := splitDatagram(datagram)
	return fmt.Sprintf("%s:%d %s", net.IP(to[1:5]), binary.BigEndian.Uint16([]byte(to[5:])), payload)
}

func (e *engine) sendOut(_ *any, assoc string, d []byte, back func([]byte)) {
	e.mu.Lock()
	e.own[name(d)]++
	e.from[assoc] = struct{}{}
	e.mu.Unlock()
	back(d)
}

func (e *engine) route(state *any, _ string, d []byte, back func([]byte)) {
	if *state == nil {
		*state = "vpn"
		if ip, _, _ := strings.Cut(name(d), ":"); e.direct(ip) {
			*state = e.socket("u", back)
		}
	}
	if s, ok := (*state).(*assoc); ok {
		s.write(d)
		return
	}
	e.mu.Lock()
	e.vpn[name(d)]++
	e.mu.Unlock()
	back(d)
}

// socket is a program's socket that the rules send to the relay.
func (e *engine) socket(user string, answer func([]byte)) *assoc {
	port := e.relay.Port()
	a, err := (&Relay{cfg: Config{User: user, Pass: "p"}}).associate(port, func(d []byte) {
		if len(d) >= 3 { // or it is the end of the session, which is the engine's to take
			answer(d)
		}
	})
	if err != nil {
		e.t.Error(err)
	}
	return a
}

func datagram(ip string, port int, payload string) []byte {
	d := append([]byte{0, 0, 0, 1}, net.ParseIP(ip).To4()...)
	return append(binary.BigEndian.AppendUint16(d, uint16(port)), payload...)
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("not in five seconds: %s", what)
}

// A socket with many addresses, as a torrent client's: the direct ones leave by
// the one association they would have had without the relay, every other one goes
// to the VPN, nothing is lost or sent twice, and every answer comes back.
func TestManyAddressesOfOneSocket(t *testing.T) {
	e := newEngine(t, func(ip string) bool { return strings.HasPrefix(ip, "192.0.2.") })
	answers := make(chan string, 1000)
	s := e.socket("u", func(d []byte) { answers <- name(d) })
	defer s.close()
	want := map[string]bool{}
	for round := range 3 {
		for i := 1; i <= 60; i++ {
			for _, ip := range []string{"192.0.2.%d", "198.51.100.%d"} {
				ip = fmt.Sprintf(ip, i)
				text := fmt.Sprintf("round %d", round)
				s.write(datagram(ip, 6881, text))
				want[ip+":6881 "+text] = true
				if got := <-answers; got != ip+":6881 "+text {
					t.Fatalf("%s %s answered %s", ip, text, got)
				}
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for n := range want {
		own, vpn := e.own[n], e.vpn[n]
		if direct := strings.HasPrefix(n, "192.0.2."); direct && (own != 1 || vpn != 0) || !direct && (own != 0 || vpn != 1) {
			t.Errorf("%s: %d directly, %d by the VPN", n, own, vpn)
		}
	}
	if len(e.from) != 1 {
		t.Errorf("the direct addresses had %d ports", len(e.from))
	}
}

// What the rules would be asked about in a program's place is dropped where they
// name the program: the relay is not it.
func TestAProgramOfTheRulesKeepsItsFirstAddress(t *testing.T) {
	e := newEngine(t, func(string) bool { return true })
	s := e.socket("held", func([]byte) {})
	defer s.close()
	s.write(datagram("192.0.2.1", 1, "a"))
	s.write(datagram("192.0.2.2", 1, "b"))
	s.write(datagram("192.0.2.1", 1, "c"))
	until(t, "the last datagram", func() bool { e.mu.Lock(); defer e.mu.Unlock(); return e.own["192.0.2.1:1 c"] == 1 })
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.own) != 2 || len(e.vpn) != 0 {
		t.Errorf("sent directly %v, by the VPN %v", e.own, e.vpn)
	}
}

// Nothing stays behind a socket that is gone, or a relay that is.
func TestNothingStaysBehind(t *testing.T) {
	e := newEngine(t, func(ip string) bool { return ip == "192.0.2.1" })
	count := func(n int) func() bool {
		return func() bool { e.relay.mu.Lock(); defer e.relay.mu.Unlock(); return len(e.relay.sessions) == n }
	}
	got := make(chan struct{}, 9)
	open := func() *assoc {
		s := e.socket("u", func([]byte) { got <- struct{}{} })
		for _, ip := range []string{"192.0.2.1", "198.51.100.1"} {
			s.write(datagram(ip, 1, "x"))
			<-got
		}
		return s
	}
	a, b := open(), open()
	until(t, "two sockets", count(2))
	a.close()
	until(t, "one socket", count(1))
	e.relay.Close()
	until(t, "none", count(0))
	until(t, "the engine told", func() bool { return b.gone.Load() })
}

// Only who has the login gets in, and only for UDP.
func TestTheRelayIsForTheEngine(t *testing.T) {
	e := newEngine(t, func(string) bool { return true })
	for _, c := range []struct{ user, pass string }{{"u", "wrong"}, {"someone", "p"}, {"", ""}} {
		if a, err := (&Relay{cfg: Config{User: c.user, Pass: c.pass}}).associate(e.relay.Port(), func([]byte) {}); err == nil {
			a.close()
			t.Errorf("%q with %q got in", c.user, c.pass)
		}
	}
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", e.relay.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))                               //nolint:errcheck
	c.Write([]byte{5, 1, 2, 1, 1, 'u', 1, 'p', 5, 1, 0, 1, 192, 0, 2, 1, 0, 80}) //nolint:errcheck
	b := make([]byte, 14)
	if n, err := io.ReadFull(c, b); err != nil || b[5] != 7 {
		t.Errorf("CONNECT answered % x, %v", b[:n], err)
	}
}
