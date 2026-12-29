package directudp

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vair/internal/osutil"
)

const gameExe, otherExe = `C:\game.exe`, `C:\other.exe`

func isGame(path string) bool { return path == gameExe }

// kinds are the logins of the tests' engine.
var kinds = map[string]Kind{
	"held": {Tag: "of-held", Held: true},
	// The rules send all of the game's traffic directly.
	"game": {Tag: "of-game", All: true, Program: isGame},
	// The same, and a rule names another program.
	"game-named": {Tag: "of-game-named", All: true, Held: true, Program: isGame},
	// A rule about the game and an address.
	"game-to": {Tag: "of-game-to", Held: true, Program: isGame},
	// A rule about an address, and another that sends the game elsewhere.
	"not-game": {Tag: "of-not-game", Program: func(p string) bool { return !isGame(p) }},
}

// says writes a line to the engine's log.
func (e *engine) says(what string) {
	e.mu.Lock()
	silent, relay := e.silent, e.relay
	e.mu.Unlock()
	if relay != nil && !silent {
		relay.Heard([]byte("+0000 2026-01-01 00:00:00 \x1b[36mINFO\x1b[0m " + what))
	}
}

// tunneled is a session of the tunnel's, with what the engine does of it: it ends when
// a datagram without a header comes, and not with the relay's connection.
type tunneled struct {
	ctl   net.Conn
	udp   *net.UDPConn
	ended atomic.Bool
}

func (s *tunneled) write(datagram []byte) { s.udp.Write(datagram) }

// begins is a session of the tunnel's: the engine says where it comes from and where it
// goes, and sends it to the relay.
func (e *engine) begins(user, from, to string) *tunneled {
	e.logs(user, from, to)
	return e.connects(user, from)
}

func (e *engine) logs(user, from, to string) {
	e.mu.Lock()
	e.numbers++
	number := "[\x1b[38;5;1m" + strconv.Itoa(e.numbers) + "\x1b[0m 0ms] "
	e.mu.Unlock()
	e.says(number + "inbound/tun[tun-in]: inbound packet connection from " + from)
	e.says(number + "inbound/tun[tun-in]: inbound packet connection to " + to)
	e.says(number + "outbound/socks[" + kinds[user].Tag + "]: outbound packet connection to " + to)
}

func (e *engine) connects(user, from string) *tunneled {
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(e.relay.Port())))
	if err != nil {
		e.t.Fatal(err)
	}
	at, err := (&Relay{cfg: Config{User: user, Pass: "p"}}).ask(c)
	if err != nil {
		e.t.Fatal(err)
	}
	u, err := net.DialUDP("udp4", nil, at)
	if err != nil {
		e.t.Fatal(err)
	}
	s := &tunneled{ctl: c, udp: u}
	e.t.Cleanup(func() { c.Close(); u.Close() })
	go func() {
		b := make([]byte, maxDatagram)
		for {
			if n, err := u.Read(b); errors.Is(err, net.ErrClosed) {
				return
			} else if err == nil && n < 3 {
				s.ended.Store(true)
			}
		}
	}()
	e.mu.Lock()
	e.tunnel[from] = s
	e.mu.Unlock()
	return s
}

// sendFrom is what the relay sends from a port itself: the engine puts it into the
// session of the port.
func (e *engine) sendFrom(port, to netip.AddrPort, payload []byte) (io.Closer, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if slices.ContainsFunc(e.sockets, func(h osutil.UDPHolder) bool { return h.Local.Port() == port.Port() }) {
		return nil, errors.New("in use")
	}
	e.signs++
	if s := e.tunnel[port.String()]; s != nil && !e.deaf {
		s.write(datagram(to.Addr().String(), int(to.Port()), string(payload)))
	}
	return io.NopCloser(nil), nil
}

// has puts a program's sockets into the system's table, in place of those with the port.
func (e *engine) has(local string, pids ...uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()
	at := netip.MustParseAddrPort(local)
	var rest []osutil.UDPHolder
	for _, h := range e.sockets {
		if h.Local.Port() != at.Port() {
			rest = append(rest, h)
		}
	}
	for _, pid := range pids {
		e.numbers++
		rest = append(rest, osutil.UDPHolder{Local: at, ID: uint64(e.numbers), PID: pid})
	}
	e.sockets = rest
}

const game, game2, other, secret = 1, 2, 3, 4

func newTable(t *testing.T) *engine {
	e := newEngine(t, func(ip string) bool { return strings.HasPrefix(ip, "192.0.2.") })
	e.mu.Lock()
	e.paths = map[uint32]string{game: gameExe, game2: gameExe, other: otherExe}
	e.mu.Unlock()
	return e
}

func (e *engine) went(n string) (own, vpn int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.own[n], e.vpn[n]
}

// The port of a program whose traffic goes directly passes to another program: nothing
// of that one's leaves directly, the session ends, and with the program's own socket
// the next one is direct again.
func TestAPortThatChangesHands(t *testing.T) {
	const from, a, b = "172.19.0.1:5000", "192.0.2.1:1", "198.51.100.1:1"
	for _, user := range []string{"game", "game-named", "game-to", "not-game"} {
		mine, theirs := uint32(game), uint32(other)
		if user == "not-game" {
			mine, theirs = other, game
		}
		for _, c := range []struct {
			name string
			pids []uint32
			ends bool
		}{
			{"another program", []uint32{theirs}, true},
			{"a new socket of the same program", []uint32{mine}, true},
			{"another program as well", []uint32{mine, theirs}, true},
			{"nobody", nil, false},
		} {
			e := newTable(t)
			e.has("0.0.0.0:5000", mine)
			s := e.begins(user, from, a)
			s.write(datagram("192.0.2.1", 1, "before"))
			until(t, user+": the program's own", func() bool { own, _ := e.went("192.0.2.1:1 before"); return own == 1 })
			// Connecting changes the socket's address, not the socket.
			e.mu.Lock()
			e.sockets[0].Local = netip.MustParseAddrPort(from)
			e.mu.Unlock()
			s.write(datagram("192.0.2.1", 1, "connected"))
			until(t, user+": the program's own", func() bool { own, _ := e.went("192.0.2.1:1 connected"); return own == 1 })
			e.has("0.0.0.0:5000", c.pids...)
			s.write(datagram("192.0.2.1", 1, "after"))
			s.write(datagram("198.51.100.1", 1, "after"))
			if c.ends {
				until(t, user+", "+c.name+": the end", func() bool { return s.ended.Load() })
			} else if user == "game" {
				until(t, "the rules asked", func() bool { _, vpn := e.went("198.51.100.1:1 after"); return vpn == 1 })
			} else {
				time.Sleep(50 * time.Millisecond)
			}
			for _, to := range []string{a, b} {
				own, vpn := e.went(to + " after")
				if asked := user == "game" && !c.ends; own != 0 && !(asked && to == a) || vpn != 0 && !asked {
					t.Errorf("%s, %s: to %s %d directly, %d by the VPN", user, c.name, to, own, vpn)
				}
			}
			e.has("0.0.0.0:5000", mine)
			s = e.begins(user, from, a)
			s.write(datagram("192.0.2.1", 1, "again"))
			until(t, user+", "+c.name+": the next session", func() bool { own, _ := e.went("192.0.2.1:1 again"); return own == 1 })
		}
	}
}

// Where the datagrams of a program's own socket go.
func TestAddressesOfAnOwnersSocket(t *testing.T) {
	for user, want := range map[string]string{
		"game":       "192.0.2.1 own, 192.0.2.2 own, 198.51.100.1 own",
		"game-named": "192.0.2.1 own, 192.0.2.2 own, 198.51.100.1 own",
		"game-to":    "192.0.2.1 own, 192.0.2.2 none, 198.51.100.1 none",
		"not-game":   "192.0.2.1 own, 192.0.2.2 own, 198.51.100.1 vpn",
	} {
		e := newTable(t)
		e.has("0.0.0.0:5000", map[bool]uint32{true: other, false: game}[user == "not-game"])
		s := e.begins(user, "172.19.0.1:5000", "192.0.2.1:1")
		var got []string
		for _, ip := range []string{"192.0.2.1", "192.0.2.2", "198.51.100.1"} {
			s.write(datagram(ip, 1, "x"))
			where := "none"
			for range 30 {
				if own, vpn := e.went(ip + ":1 x"); own == 1 {
					where = "own"
				} else if vpn == 1 {
					where = "vpn"
				}
				time.Sleep(5 * time.Millisecond)
			}
			got = append(got, ip+" "+where)
		}
		if all := strings.Join(got, ", "); all != want {
			t.Errorf("%s: %s\nwant %s", user, all, want)
		}
	}
}

// A program the system does not name: its first datagrams go nowhere, and a session that
// began while its socket was there is let through. A socket opened since is not.
func TestAProgramTheSystemDoesNotName(t *testing.T) {
	e := newTable(t)
	try := func(what string) (went bool) {
		s := e.begins("game", "172.19.0.1:5000", "192.0.2.1:1")
		s.write(datagram("192.0.2.1", 1, what))
		until(t, what+": an end", func() bool { own, _ := e.went("192.0.2.1:1 " + what); went = own > 0; return went || s.ended.Load() })
		return went
	}
	e.has("0.0.0.0:5000", secret)
	if try("first") {
		t.Error("sent before anything was known")
	}
	if !try("second") {
		t.Error("a socket that has been there does not get through")
	}
	e.has("0.0.0.0:5000", secret)
	if try("another socket") {
		t.Error("another socket is taken for the first")
	}
	if own, vpn := len(e.own), len(e.vpn); own != 1 || vpn != 0 {
		t.Errorf("sent directly %v, by the VPN %v", e.own, e.vpn)
	}
}

// Sockets that begin with the same address in the same moment: the log does not say
// which session is whose.
func atOnce(t *testing.T, e *engine, ports ...string) (all []*tunneled) {
	for _, port := range ports {
		e.has("0.0.0.0:"+port, game)
		e.logs("game", "172.19.0.1:"+port, "192.0.2.1:1")
	}
	for i, port := range ports {
		s := e.connects("game", "172.19.0.1:"+port)
		all = append(all, s)
		s.write(datagram("192.0.2.1", 1, port))
		until(t, "the program's own", func() bool { own, _ := e.went("192.0.2.1:1 " + ports[i]); return own == 1 })
	}
	return all
}

// When one of them is closed the others go on, by the way out they had, and the port of
// the closed one is nobody else's to use.
func TestSessionsAtOnce(t *testing.T) {
	e := newTable(t)
	all := atOnce(t, e, "5000", "5001", "5002")
	sends := func(i int, what string) { all[i].write(datagram("192.0.2.1", 1, what)) }
	e.has("0.0.0.0:5001")
	for _, i := range []int{0, 2, 0, 2} {
		sends(i, "after")
	}
	until(t, "what the others send", func() bool { own, _ := e.went("192.0.2.1:1 after"); return own == 4 })
	e.mu.Lock()
	ways, signs := len(e.from), e.signs
	e.mu.Unlock()
	if ways != 3 || signs != 1 {
		t.Errorf("%d ways out for three sockets, the relay has asked %d times", ways, signs)
	}
	e.has("0.0.0.0:5001", other)
	sends(1, "another's")
	until(t, "the end of its session", func() bool { return all[1].ended.Load() })
	sends(0, "still")
	until(t, "what the first sends", func() bool { own, _ := e.went("192.0.2.1:1 still"); return own == 1 })
	e.has("0.0.0.0:5000", other)
	sends(0, "another's")
	until(t, "the end of the first", func() bool { return all[0].ended.Load() })
	if own, vpn := e.went("192.0.2.1:1 another's"); own+vpn != 0 || all[2].ended.Load() {
		t.Errorf("another's: %d directly, %d by the VPN; the third has ended: %v", own, vpn, all[2].ended.Load())
	}
}

// Where it does not come out whose the port was, they all end: another program has it,
// what the relay sends does not come, or it comes by a session that is none of them.
func TestSessionsAtOnceThatAreNotToldApart(t *testing.T) {
	for what, spoil := range map[string]func(*engine){
		"another program": func(e *engine) { e.has("0.0.0.0:5001", other) },
		"no answer":       func(e *engine) { e.has("0.0.0.0:5001"); e.mu.Lock(); e.deaf = true; e.mu.Unlock() },
		"another session": func(e *engine) {
			e.has("0.0.0.0:5001")
			e.connects("game", "172.19.0.1:5001")
		},
		"the port once more": func(e *engine) {
			e.logs("game", "172.19.0.1:5002", "192.0.2.1:1")
			e.logs("game", "172.19.0.1:5001", "192.0.2.1:1")
			e.has("0.0.0.0:5001")
		},
	} {
		e := newTable(t)
		if what == "the port once more" { // one of them is yet to come
			e.logs("game", "172.19.0.1:5009", "192.0.2.1:1")
			e.has("0.0.0.0:5009", game)
		}
		all := atOnce(t, e, "5000", "5001")
		spoil(e)
		for i, s := range all {
			s.write(datagram("192.0.2.1", 1, "after"))
			until(t, what+": the end of session "+strconv.Itoa(i), func() bool { return s.ended.Load() })
		}
		if own, vpn := e.went("192.0.2.1:1 after"); own+vpn != 0 {
			t.Errorf("%s: %d directly, %d by the VPN", what, own, vpn)
		}
	}
}

// A proxy's connection among them has no port, and goes on when the port is closed.
func TestAProxysConnectionAmongSessions(t *testing.T) {
	e := newTable(t)
	e.says("[90 0ms] inbound/socks[share-in]: [someone] inbound packet connection to 192.0.2.1:1")
	e.says("[90 0ms] outbound/socks[of-game]: outbound packet connection to 192.0.2.1:1")
	e.has("0.0.0.0:5000", game)
	e.logs("game", "172.19.0.1:5000", "192.0.2.1:1")
	s, p := e.connects("game", "172.19.0.1:5000"), e.connects("game", "")
	for i, one := range []*tunneled{s, p} {
		one.write(datagram("192.0.2.1", 1, strconv.Itoa(i)))
		until(t, "the first", func() bool { own, _ := e.went("192.0.2.1:1 " + strconv.Itoa(i)); return own == 1 })
	}
	e.has("0.0.0.0:5000")
	for range 3 {
		p.write(datagram("192.0.2.1", 1, "proxy"))
	}
	until(t, "the proxy's", func() bool { own, _ := e.went("192.0.2.1:1 proxy"); return own == 3 })
	e.has("0.0.0.0:5000", other)
	s.write(datagram("192.0.2.1", 1, "another's"))
	until(t, "the end", func() bool { return s.ended.Load() })
	if own, _ := e.went("192.0.2.1:1 another's"); own != 0 {
		t.Error("another program's datagram has left directly")
	}
}

// Without the engine's log nothing leaves. What comes from a proxy's connection, or from
// another device, has no port here to be asked about.
func TestWhereASessionComesFrom(t *testing.T) {
	e := newTable(t)
	e.mu.Lock()
	e.silent = true
	e.mu.Unlock()
	s := e.begins("game", "172.19.0.1:5000", "192.0.2.1:1")
	s.write(datagram("192.0.2.1", 1, "silent"))
	until(t, "the end", func() bool { return s.ended.Load() })
	e.mu.Lock()
	e.silent = false
	e.mu.Unlock()

	e.says("[90 0ms] inbound/socks[share-in]: [someone] inbound packet connection to 192.0.2.3:1")
	e.says("[90 0ms] outbound/socks[of-game]: outbound packet connection to 192.0.2.3:1")
	p := e.connects("game", "")
	p.write(datagram("192.0.2.3", 1, "proxy"))
	until(t, "the proxy's", func() bool { own, _ := e.went("192.0.2.3:1 proxy"); return own == 1 })

	d := e.begins("not-game", "198.51.100.77:5000", "192.0.2.1:1")
	d.write(datagram("192.0.2.1", 1, "device"))
	until(t, "the other device's", func() bool { own, _ := e.went("192.0.2.1:1 device"); return own == 1 })
	// Asking the system each time whether the address is this computer's takes longer.
	at := time.Now()
	for sent := 50; sent <= 1000; sent += 50 { // the sockets' buffers do not hold more
		for range 50 {
			d.write(datagram("192.0.2.1", 1, "many"))
		}
		until(t, "many of its own", func() bool { own, _ := e.went("192.0.2.1:1 many"); return own == sent })
	}
	if took := time.Since(at); took > 5*time.Second {
		t.Errorf("a thousand datagrams of another device's took %v", took)
	}
	if own, vpn := e.went("192.0.2.1:1 silent"); own+vpn != 0 {
		t.Error("sent without the log")
	}
}
