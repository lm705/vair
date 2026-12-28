package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// SOCKS over UDP, through Vair.
//
// A SOCKS client that wants UDP sends UDP ASSOCIATE on its TCP connection and
// is told where to send its datagrams. The engine behind Vair's SOCKS port
// listens on 127.0.0.1 and answers with that: right for a program on this
// machine, and useless to a phone, for which 127.0.0.1 is the phone itself — a
// device on the LAN could use the proxy for TCP and not for UDP (calls in
// Telegram, games, QUIC). For such a client Vair opens a relay of its own on
// the address the device reached the proxy at, puts that address in the
// answer, and carries the datagrams between the device and the engine. The
// SOCKS header of each datagram is the engine's business and passes unchanged.
// The relay lives as long as the TCP connection that asked for it, and takes
// datagrams only from the address of that connection's client.
//
// A client on this machine gets the same relay, on 127.0.0.1. It could reach
// the engine's own, but then its datagrams went past Vair's counter: in TUN
// mode — where sing-box is that client, carrying every UDP flow on the
// machine — a thousand NTP exchanges moved the session's traffic by the few
// kilobytes of TCP around them. QUIC, calls and games were missing from the
// statistics and from what the liveness check reads as the server answering.

// socksCmdWatch reads a SOCKS5 client's side of the handshake as it passes and
// remembers the command of its request (1 CONNECT, 3 UDP ASSOCIATE).
type socksCmdWatch struct {
	buf   []byte
	done  bool
	hello []byte // what came before a UDP ASSOCIATE; there once cmd is
	cmd   atomic.Uint32
}

func (w *socksCmdWatch) feed(p []byte) {
	if w.done {
		return
	}
	w.buf = append(w.buf, p...)
	cmd, at, state := socks5ClientCmd(w.buf)
	if state == spyNeedMore && len(w.buf) < 1024 {
		return
	}
	if state == spyFound {
		if cmd == 0x03 {
			w.hello = slices.Clone(w.buf[:at])
		}
		w.cmd.Store(uint32(cmd))
	}
	w.done, w.buf = true, nil
}

// socks5ClientCmd walks the greeting and the optional username/password
// exchange to the request, which begins at at, and its command byte.
func socks5ClientCmd(b []byte) (cmd byte, at, state int) {
	if len(b) < 2 {
		return 0, 0, spyNeedMore
	}
	if b[0] != 0x05 {
		return 0, 0, spyNot
	}
	off := 2 + int(b[1])
	if len(b) < off+1 {
		return 0, 0, spyNeedMore
	}
	if b[off] == 0x01 { // RFC 1929
		if len(b) < off+2 {
			return 0, 0, spyNeedMore
		}
		ulen := int(b[off+1])
		if len(b) < off+3+ulen {
			return 0, 0, spyNeedMore
		}
		off += 3 + ulen + int(b[off+2+ulen])
	}
	if len(b) < off+2 {
		return 0, 0, spyNeedMore
	}
	if b[off] != 0x05 {
		return 0, 0, spyNot
	}
	return b[off+1], off, spyFound
}

// socksReplyRewriter passes the engine's side of a SOCKS5 handshake through,
// and replaces the address in the answer to a UDP ASSOCIATE with the one
// returned by relay. Everything after the handshake passes untouched.
type socksReplyRewriter struct {
	r     io.Reader
	cmd   func() byte
	relay func(engine *net.UDPAddr) (atyp byte, addr net.IP, port int, ok bool)

	buf    []byte
	out    []byte
	stage  int // 0 method choice, 1 password answer, 2 request answer, 3 through
	method byte
}

func (w *socksReplyRewriter) Read(p []byte) (int, error) {
	for {
		if len(w.out) > 0 {
			n := copy(p, w.out)
			w.out = w.out[n:]
			return n, nil
		}
		if w.stage == 3 {
			return w.r.Read(p)
		}
		tmp := make([]byte, 512)
		n, err := w.r.Read(tmp)
		w.buf = append(w.buf, tmp[:n]...)
		w.parse()
		if err != nil {
			// Whatever was held back still goes out before the end.
			w.out = append(w.out, w.buf...)
			w.buf = nil
			w.stage = 3
			if len(w.out) == 0 {
				return 0, err
			}
		}
	}
}

// parse moves complete messages from buf to out, rewriting the one it is for.
func (w *socksReplyRewriter) parse() {
	for w.stage < 3 {
		switch w.stage {
		case 0, 1:
			if len(w.buf) < 2 {
				return
			}
			msg := w.buf[:2]
			if w.stage == 0 {
				if msg[0] != 0x05 || msg[1] == 0xFF {
					w.through()
					return
				}
				w.method = msg[1]
				w.stage = 2
				if w.method == 0x02 {
					w.stage = 1
				}
			} else {
				if msg[1] != 0x00 {
					w.through()
					return
				}
				w.stage = 2
			}
			w.out = append(w.out, msg...)
			w.buf = w.buf[2:]
		case 2:
			if len(w.buf) < 5 {
				return
			}
			var alen int
			switch w.buf[3] {
			case 0x01:
				alen = 4
			case 0x04:
				alen = 16
			case 0x03:
				alen = 1 + int(w.buf[4])
			default:
				w.through()
				return
			}
			total := 4 + alen + 2
			if len(w.buf) < total {
				return
			}
			msg := w.buf[:total]
			w.buf = w.buf[total:]
			w.stage = 3
			if msg[0] == 0x05 && msg[1] == 0x00 && w.cmd() == 0x03 && msg[3] != 0x03 {
				if atyp, addr, rport, ok := w.relay(socksRelayAddr(msg[4:4+alen], msg[4+alen:])); ok {
					rep := []byte{0x05, 0x00, 0x00, atyp}
					rep = append(rep, addr...)
					rep = binary.BigEndian.AppendUint16(rep, uint16(rport))
					msg = rep
				}
			}
			w.out = append(w.out, msg...)
			w.out = append(w.out, w.buf...)
			w.buf = nil
		}
	}
}

// through gives up on reading the handshake and passes everything on.
func (w *socksReplyRewriter) through() {
	w.out = append(w.out, w.buf...)
	w.buf = nil
	w.stage = 3
}

// socksDatagramDest is where a datagram from a SOCKS client is going, "" when it
// does not say.
func socksDatagramDest(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	dest, _, _ := socksAddr(b[3:])
	return dest
}

// udpAssoc is one relay: a socket on the client-facing address, and one towards
// the UDP port of the engine that has the association now (follow).
type udpAssoc struct {
	of     *relay
	hello  []byte // the client's greeting and login, for the next engine
	front  *net.UDPConn
	client atomic.Pointer[net.UDPAddr]
	back   atomic.Pointer[udpBack]

	mu   sync.Mutex
	over bool
}

// udpBack is the engine's end of it: the association lives as long as asked, the
// connection it was asked for on, does.
type udpBack struct {
	conn    *net.UDPConn
	asked   net.Conn
	counter *trafficCounter
}

func (b *udpBack) close() {
	b.conn.Close()
	b.asked.Close()
}

func (a *udpAssoc) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.over {
		return
	}
	a.over = true
	a.front.Close()
	a.back.Load().close()
}

// openUDPAssoc starts a relay for a client at clientIP, reached on localIP,
// towards the engine's relay address, asked for on asked. It counts what it
// carries, for the connection of the association too.
func openUDPAssoc(localIP, clientIP net.IP, engine *net.UDPAddr, asked net.Conn, hello []byte, counter *trafficCounter, of *relay) (*udpAssoc, error) {
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
	if err != nil {
		return nil, err
	}
	a := &udpAssoc{of: of, hello: hello, front: front}
	if err := a.lead(engine, asked, counter); err != nil {
		front.Close()
		return nil, err
	}
	go func() { // device → engine
		buf := make([]byte, 64<<10)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				a.close()
				return
			}
			if !from.IP.Equal(clientIP) {
				continue // only the client that asked
			}
			a.client.Store(from)
			if of.dest.Load() == nil {
				if dest := socksDatagramDest(buf[:n]); dest != "" {
					of.dest.Store(&dest)
				}
			}
			back := a.back.Load()
			if _, err := back.conn.Write(buf[:n]); err == nil {
				back.counter.Up.Add(int64(n))
				of.udp.Add(int64(n))
			}
		}
	}()
	return a, nil
}

// lead has the relay send to engine from now on.
func (a *udpAssoc) lead(engine *net.UDPAddr, asked net.Conn, counter *trafficCounter) error {
	conn, err := net.DialUDP("udp", nil, engine)
	if err != nil {
		return err
	}
	b := &udpBack{conn: conn, asked: asked, counter: counter}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.over {
		conn.Close()
		return net.ErrClosed
	}
	if was := a.back.Swap(b); was != nil {
		was.close()
	}
	go a.answers(b)
	return nil
}

// answers carries what comes from the engine to the device.
func (a *udpAssoc) answers(b *udpBack) {
	buf := make([]byte, 64<<10)
	for {
		n, err := b.conn.Read(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// The engine's port is gone, and the engine with it: the end of asked
			// says so (follow).
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if to := a.client.Load(); to != nil {
			if _, err := a.front.WriteToUDP(buf[:n], to); err == nil {
				a.of.udp.Add(int64(n))
				b.counter.Down.Add(int64(n))
				// Datagrams from the engine's relay carry what the far end
				// sent: the server's bytes, by definition (see ServerDown).
				b.counter.ServerDown.Add(int64(n))
				a.of.back.Add(int64(n))
			}
		}
	}
}

// follow is called when the server the association was on, via, is over, and
// keeps it on the present one for as long as the client wants it. A client is
// told by the end of its connection, and sing-box, which carries every UDP flow
// of a tunnel, does not look: it went on sending the flow into a relay that was no
// longer there. Returns the server it ended on.
func (a *udpAssoc) follow(to *legSwitch, via *leg) *leg {
	for {
		next := to.move(via, a.of)
		if next == nil {
			return via
		}
		via = next
		switch asked, err := a.join(via); {
		case errors.Is(err, net.ErrClosed):
			return via // the client's connection has ended
		case err != nil:
			vlog("info", "a UDP flow could not go over to %s: %v", via.name, err)
		default:
			io.Copy(io.Discard, asked) //nolint:errcheck // until the engine, or a, closes it
		}
	}
}

// join has the relay lead to the engine of l.
func (a *udpAssoc) join(l *leg) (asked net.Conn, err error) {
	asked, err = net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(l.socks)), 5*time.Second)
	if err != nil {
		return nil, err
	}
	engine, err := socksAssociate(asked, a.hello)
	if err == nil {
		err = a.lead(engine, asked, l.counter)
	}
	if err != nil {
		asked.Close()
		return nil, err
	}
	return asked, nil
}

// socksAssociate asks an engine for a UDP association with the greeting and the
// login a client began with, and returns where to send the datagrams.
func socksAssociate(conn net.Conn, hello []byte) (*net.UDPAddr, error) {
	conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	defer conn.SetDeadline(time.Time{})               //nolint:errcheck
	b := make([]byte, 16)
	say := func(what []byte, n int) error {
		if _, err := conn.Write(what); err != nil {
			return err
		}
		_, err := io.ReadFull(conn, b[:n])
		return err
	}
	greeting := 2 + int(hello[1])
	if err := say(hello[:greeting], 2); err != nil {
		return nil, err
	}
	if b[1] == 0x02 && len(hello) > greeting {
		if err := say(hello[greeting:], 2); err != nil {
			return nil, err
		}
		if b[1] != 0x00 {
			return nil, errors.New("the login is not accepted")
		}
	} else if b[1] != 0x00 {
		return nil, errors.New("no common way to log in")
	}
	if err := say([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}, 4); err != nil {
		return nil, err
	}
	size := map[byte]int{0x01: 4, 0x04: 16}[b[3]]
	if b[1] != 0x00 || size == 0 {
		return nil, fmt.Errorf("the association is refused (%d)", b[1])
	}
	addr := make([]byte, size+2)
	if _, err := io.ReadFull(conn, addr); err != nil {
		return nil, err
	}
	return socksRelayAddr(addr[:size], addr[size:]), nil
}

// socksRelayAddr is the relay in an engine's answer. One without an address is
// where the engine is.
func socksRelayAddr(ip, port []byte) *net.UDPAddr {
	a := &net.UDPAddr{IP: append(net.IP(nil), ip...), Port: int(binary.BigEndian.Uint16(port))}
	if a.IP.IsUnspecified() {
		a.IP = net.IPv4(127, 0, 0, 1)
	}
	return a
}

// socksUDPRelay wraps the two directions of a SOCKS connection so that a UDP
// ASSOCIATE it makes gets Vair's relay: one the client can reach — on the
// address it reached the proxy at — and that counts what it carries. engine is the
// connection it is asked for on. cleanup ends the relay with the client's.
func socksUDPRelay(client, engine net.Conn, counter *trafficCounter, of *relay) (watch *socksCmdWatch, wrap func(io.Reader) io.Reader, cleanup func()) {
	remote, _ := client.RemoteAddr().(*net.TCPAddr)
	local, _ := client.LocalAddr().(*net.TCPAddr)
	if remote == nil || local == nil {
		return nil, nil, func() {}
	}
	watch = &socksCmdWatch{}
	var mu sync.Mutex
	over := false
	relay := func(to *net.UDPAddr) (byte, net.IP, int, bool) {
		mu.Lock()
		defer mu.Unlock()
		if over {
			return 0, nil, 0, false
		}
		a, err := openUDPAssoc(local.IP, remote.IP, to, engine, watch.hello, counter, of)
		if err != nil {
			vlog("warn", "SOCKS UDP for %s: no relay: %v", remote.IP, err)
			return 0, nil, 0, false
		}
		of.assoc.Store(a)
		port := a.front.LocalAddr().(*net.UDPAddr).Port
		if ip4 := local.IP.To4(); ip4 != nil {
			return 0x01, ip4, port, true
		}
		return 0x04, local.IP.To16(), port, true
	}
	wrap = func(r io.Reader) io.Reader {
		return &socksReplyRewriter{r: r, cmd: func() byte { return byte(watch.cmd.Load()) }, relay: relay}
	}
	cleanup = func() {
		mu.Lock()
		defer mu.Unlock()
		over = true
		if a := of.assoc.Load(); a != nil {
			a.close()
		}
	}
	return watch, wrap, cleanup
}
