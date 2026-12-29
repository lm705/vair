// Package directudp gives each address a UDP socket writes to a route of its
// own, for the sockets that began with an address outside the VPN.
//
// Both engines choose a route by a socket's first datagram and send the rest
// after it, whatever their addresses. A program that first wrote to a device
// behind the router, or to a site of a country left direct, and then to an
// address on the internet had the second datagram leave past the VPN, from the
// computer's own address; a web page can have a browser do that by naming two
// STUN servers. The engines' own remedy, a connected socket, hands the second
// address's datagrams to the first one.
//
// So what the rules send out directly over UDP comes here instead, over SOCKS,
// and goes back to the engine by one of two listeners:
//
//   - own: everything from there leaves directly. It takes the datagrams to the
//     address the socket began with.
//   - look: a connection from there is a new one, and the rules choose its
//     route. Every other address gets one of its own.
//
// An address the rules send out directly as well comes back here as the first
// one of another socket. The relay knows it by its content (claim) and from then
// on sends it by the first socket's own way: a game or a torrent client with
// many direct peers keeps one port for all of them, as without the relay.
//
// Sockets that began with an address behind the VPN never come here.
//
// Where a rule names programs, a socket is more than its port: the engine knows one
// by the port alone, for minutes, and the port of a program that has closed its
// socket goes to the next one that asks. Those sockets come under logins of their own
// (Kind), and each datagram is held until it is known that the port still has the
// owner it had (owner.go).
package directudp

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash/maphash"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/osutil"
)

const (
	// maxSessions is how many sockets are served at once, maxLooks how many
	// addresses of one have a connection of their own. The least recently used
	// one makes room: each takes a few of the system's ports.
	maxSessions = 1024
	maxLooks    = 256
	// claimFor is how long an address may take to come back from the rules.
	claimFor = 5 * time.Second
	// settleFor lets the datagrams under way by a look arrive after its address
	// turned out to be a direct one.
	settleFor = 2 * time.Second
	// lookIdle is how long a look may be silent: xray does not end one.
	lookIdle = 5 * time.Minute

	handshakeTimeout = 5 * time.Second
	maxDatagram      = 64 << 10
	// socketBuffer holds a burst: the system's default is 64 KB on Windows.
	socketBuffer = 4 << 20
)

// Config is what the relay needs to know of the engine it serves.
type Config struct {
	// User and Pass guard the relay and the engine's two listeners.
	User, Pass string
	// Kind says what is meant by another user's name, with the same password.
	Kind func(user string) (kind Kind, known bool)
	// Sockets are the system's UDP sockets that have one of the ports, Program the
	// file one belongs to, "" when the system does not say. Nil: osutil's.
	Sockets func(ports map[uint16]bool) ([]osutil.UDPHolder, error)
	Program func(osutil.UDPHolder) string
	// SendFrom sends a datagram from a port of this computer that is free, and keeps
	// the port until what it returns is closed. Nil: a socket of the system's.
	SendFrom func(port, to netip.AddrPort, datagram []byte) (io.Closer, error)
	// Own and Look are the ports of the engine's listeners on 127.0.0.1.
	Own, Look int
	// Logf takes the few lines there are to say. No addresses are in them.
	Logf func(level, format string, args ...interface{})
}

// Kind is what the rules have to do with a program's socket.
type Kind struct {
	// Tag is the outbound by which the engine sends it here, as its log has it.
	Tag string
	// All of its datagrams leave directly, wherever they go. Held: those to other
	// addresses than the first are dropped, and with All those that may be another
	// program's, because the rules name programs, and a connection of the relay's is
	// not theirs.
	All, Held bool
	// Program reports whether such a socket may be of this program. With nil it is
	// all the same whose it is.
	Program func(path string) bool
}

// Relay is the listener the engine sends its direct UDP to.
type Relay struct {
	cfg  Config
	ln   net.Listener
	seed maphash.Seed
	log  engineLog
	asks owners

	mu       sync.Mutex
	closed   bool
	sessions map[*session]struct{}
	waiting  map[ticket][]*session
}

// ticket is a datagram on its way through the rules.
type ticket struct {
	to  string
	sum uint64
}

// Listen starts a relay on a free port of 127.0.0.1.
func Listen(cfg Config) (*Relay, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, string, ...interface{}) {}
	}
	if cfg.Sockets == nil {
		cfg.Sockets, cfg.Program = osutil.UDPHolders, osutil.UDPHolder.Program
	}
	if cfg.SendFrom == nil {
		cfg.SendFrom = sendFrom
	}
	r := &Relay{cfg: cfg, ln: ln, seed: maphash.MakeSeed(),
		sessions: map[*session]struct{}{}, waiting: map[ticket][]*session{}}
	r.log.init()
	r.asks.init()
	go r.accept()
	go r.judge()
	return r, nil
}

// Port is the one the engine is to be told.
func (r *Relay) Port() int { return r.ln.Addr().(*net.TCPAddr).Port }

// Close ends the relay and everything that goes through it.
func (r *Relay) Close() {
	r.mu.Lock()
	r.closed = true
	all := make([]*session, 0, len(r.sessions))
	for s := range r.sessions {
		all = append(all, s)
	}
	r.mu.Unlock()
	r.ln.Close()
	r.asks.close()
	for _, s := range all {
		s.close()
	}
}

// Closed reports whether it has ended.
func (r *Relay) Closed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

func (r *Relay) accept() {
	for {
		c, err := r.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go r.serve(c)
	}
}

// serve is one UDP ASSOCIATE of the engine's: one socket of a program. It lives
// as long as the connection that asked for it.
func (r *Relay) serve(c net.Conn) {
	defer hangUp(c)
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		r.cfg.Logf("warning", "direct UDP: no port: %v", err)
		return
	}
	defer front.Close()
	front.SetReadBuffer(socketBuffer)               //nolint:errcheck
	c.SetDeadline(time.Now().Add(handshakeTimeout)) //nolint:errcheck
	user, err := r.greet(c, front.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		c.Close() // in its own time, for the refusal to be read
		return
	}
	c.SetDeadline(time.Time{}) //nolint:errcheck
	kind, _ := r.kind(user)
	s := &session{relay: r, ctl: c, front: front, kind: kind,
		direct: map[string]bool{}, looks: map[string]*assoc{}}
	if !r.add(s) {
		return
	}
	defer s.close()
	go s.run()
	io.Copy(io.Discard, c) //nolint:errcheck
}

// add takes a session in, in place of the least recently used one when there
// are too many.
func (r *Relay) add(s *session) bool {
	s.used.Store(time.Now().UnixNano())
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return false
	}
	var oldest *session
	if len(r.sessions) >= maxSessions {
		for o := range r.sessions {
			if oldest == nil || o.used.Load() < oldest.used.Load() {
				oldest = o
			}
		}
	}
	r.sessions[s] = struct{}{}
	r.mu.Unlock()
	if oldest != nil {
		oldest.close()
	}
	return true
}

// expect notes that s has sent the rules a datagram, and claim finds out whose
// the first datagram of a new session is: the rules have sent it back, so its
// address is a direct one. Address and content together, because the rules look
// at both; two sockets with the same datagram for the same address may be taken
// for each other, and the rules say the same of both.
func (r *Relay) expect(s *session, to string, payload []byte) {
	t := ticket{to, maphash.Bytes(r.seed, payload)}
	r.mu.Lock()
	r.waiting[t] = append(r.waiting[t], s)
	r.mu.Unlock()
	time.AfterFunc(claimFor, func() { r.take(t, s) })
}

func (r *Relay) claim(to string, payload []byte) *session {
	return r.take(ticket{to, maphash.Bytes(r.seed, payload)}, nil)
}

// take removes one of the sessions waiting with t, s or any.
func (r *Relay) take(t ticket, s *session) *session {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.waiting[t]
	for i, w := range list {
		if s != nil && w != s {
			continue
		}
		if len(list) == 1 {
			delete(r.waiting, t)
		} else {
			r.waiting[t] = append(list[:i:i], list[i+1:]...)
		}
		return w
	}
	return nil
}

// session is one UDP socket of a program, as the engine passes it on.
type session struct {
	relay *Relay
	ctl   net.Conn
	front *net.UDPConn
	kind  Kind
	from  atomic.Pointer[netip.AddrPort] // the engine's socket
	used  atomic.Int64
	whose ownership

	// Only run touches these, or judge once run has given it a datagram.
	first string   // the address the socket began with
	owner *session // set when the socket is another one's look, come back

	mu     sync.Mutex
	closed bool
	own    *assoc
	direct map[string]bool   // addresses that go by own besides first
	looks  map[string]*assoc // addresses with a route of their own
}

// run takes the program's datagrams, SOCKS header and all.
func (s *session) run() {
	asked := s.kind.Program != nil
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := s.front.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(time.Millisecond) // Windows reports here that an answer was not taken
			continue
		}
		if known := s.from.Load(); known == nil {
			s.from.Store(&from)
		} else if *known != from {
			continue // only the socket that began
		}
		to, payload := splitDatagram(buf[:n])
		if to == "" {
			continue
		}
		s.used.Store(time.Now().UnixNano())
		if s.relay.asks.arrived(s, payload) {
			continue
		}
		if asked && s.first == "" {
			// The rules have gone by this address, whatever becomes of the datagram.
			s.first = to
			if !s.findOut() {
				s.close()
				return
			}
			asked = !s.whose.tied
		}
		if asked {
			s.relay.asks.add(s, buf[:n])
			continue
		}
		s.pass(to, payload, buf[:n])
	}
}

// pass sends a datagram on.
func (s *session) pass(to string, payload, datagram []byte) {
	if s.first == "" {
		s.first = to
		if s.owner = s.relay.claim(to, payload); s.owner != nil {
			s.owner.settle(to, s)
		}
	}
	switch {
	case s.owner != nil:
		s.owner.sendOwn(datagram)
	case to == s.first || s.kind.All || s.isDirect(to):
		s.sendOwn(datagram)
	case s.kind.Held:
	default:
		s.look(to, payload, datagram)
	}
}

func (s *session) isDirect(to string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.direct[to]
}

// sendOwn sends a datagram out directly, from the one port the socket has there.
func (s *session) sendOwn(datagram []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if s.own == nil || s.own.gone.Load() {
		a, err := s.relay.associate(s.relay.cfg.Own, s.answer)
		if err != nil {
			s.relay.cfg.Logf("warning", "direct UDP: the engine takes nothing: %v", err)
			return
		}
		s.own = a
	}
	s.own.write(datagram)
}

// look sends a datagram to the rules, on a connection its address has alone.
func (s *session) look(to string, payload, datagram []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	a := s.looks[to]
	if a == nil || a.gone.Load() {
		s.makeRoom()
		var err error
		if a, err = s.relay.associate(s.relay.cfg.Look, s.answer); err != nil {
			s.relay.cfg.Logf("warning", "direct UDP: the engine takes nothing: %v", err)
			return
		}
		s.looks[to] = a
		// The direct port of the socket is one of the family it began with, and
		// sends to addresses only; a name keeps the way it finds.
		if isAddress(to) && to[0] == s.first[0] {
			s.relay.expect(s, to, payload)
		}
	}
	a.write(datagram)
}

// makeRoom drops the looks that have ended or fallen silent, and the least
// recently used one when there are too many.
func (s *session) makeRoom() {
	oldest, silent := "", time.Now().Add(-lookIdle).UnixNano()
	for to, a := range s.looks {
		if a.gone.Load() || a.used.Load() < silent {
			a.close()
			delete(s.looks, to)
		} else if oldest == "" || a.used.Load() < s.looks[oldest].used.Load() {
			oldest = to
		}
	}
	if len(s.looks) >= maxLooks {
		s.looks[oldest].close()
		delete(s.looks, oldest)
	}
}

// settle has the datagrams to an address go directly from now on: the rules sent
// it back, as the session came.
func (s *session) settle(to string, came *session) {
	s.mu.Lock()
	if len(s.direct) >= 16*maxLooks {
		clear(s.direct) // they are asked about again
	}
	s.direct[to] = true
	a := s.looks[to]
	delete(s.looks, to)
	s.mu.Unlock()
	time.AfterFunc(settleFor, func() {
		came.close()
		if a != nil {
			a.close()
		}
	})
}

// answer passes a datagram back to the program.
func (s *session) answer(datagram []byte) {
	if from := s.from.Load(); from != nil {
		s.used.Store(time.Now().UnixNano())
		s.front.WriteToUDPAddrPort(datagram, *from) //nolint:errcheck
	}
}

func (s *session) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	all := []*assoc{}
	if s.own != nil {
		all = append(all, s.own)
	}
	for _, a := range s.looks {
		all = append(all, a)
	}
	s.mu.Unlock()
	s.relay.mu.Lock()
	delete(s.relay.sessions, s)
	s.relay.mu.Unlock()
	// sing-box does not look at the connection. A datagram without a header ends its
	// session, and the program's next one begins another; without it those that follow
	// would go nowhere until the system says that the port is closed.
	if from := s.from.Load(); from != nil {
		s.front.WriteToUDPAddrPort([]byte{0}, *from) //nolint:errcheck
	}
	hangUp(s.ctl) // and serve closes front
	s.front.Close()
	for _, a := range all {
		a.close()
	}
}

// assoc is a UDP association with one of the engine's listeners.
type assoc struct {
	ctl  net.Conn
	udp  *net.UDPConn
	used atomic.Int64
	gone atomic.Bool
}

// associate opens one, for an address with its kind and port; answer gets what comes
// back on it.
func (r *Relay) associate(port int, answer func([]byte)) (*assoc, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), handshakeTimeout)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(handshakeTimeout)) //nolint:errcheck
	at, err := r.ask(c)
	if err == nil {
		c.SetDeadline(time.Time{}) //nolint:errcheck
		var u *net.UDPConn
		if u, err = net.DialUDP("udp4", nil, at); err == nil {
			u.SetReadBuffer(socketBuffer) //nolint:errcheck
			a := &assoc{ctl: c, udp: u}
			a.used.Store(time.Now().UnixNano())
			go func() {
				io.Copy(io.Discard, c) //nolint:errcheck
				a.close()
			}()
			go a.read(answer)
			return a, nil
		}
	}
	hangUp(c)
	return nil, err
}

func (a *assoc) read(answer func([]byte)) {
	buf := make([]byte, maxDatagram)
	for {
		n, err := a.udp.Read(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			if a.gone.Load() {
				return
			}
			time.Sleep(time.Millisecond) // the engine's port is not there: its connection ends next
			continue
		}
		a.used.Store(time.Now().UnixNano())
		answer(buf[:n])
	}
}

func (a *assoc) write(datagram []byte) {
	a.used.Store(time.Now().UnixNano())
	a.udp.Write(datagram) //nolint:errcheck
}

func (a *assoc) close() {
	if !a.gone.Swap(true) {
		hangUp(a.ctl)
		a.udp.Close()
	}
}

// hangUp closes without the wait that keeps a port taken for a minute or two:
// there may be many of these, and the system's ports are for everyone.
func hangUp(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok {
		t.SetLinger(0) //nolint:errcheck
	}
	c.Close()
}

// ─────────────── SOCKS5 ───────────────

var (
	errNotSOCKS = errors.New("not a SOCKS5 answer")
	errRefused  = errors.New("refused")
)

// kind is what a user's name stands for.
func (r *Relay) kind(user string) (kind Kind, known bool) {
	if user == r.cfg.User {
		return Kind{}, true
	}
	if r.cfg.Kind == nil {
		return Kind{}, false
	}
	return r.cfg.Kind(user)
}

// greet answers the engine: a login, a UDP ASSOCIATE, the port to send to.
func (r *Relay) greet(c net.Conn, port int) (user string, err error) {
	b := make([]byte, 512)
	if _, err = io.ReadFull(c, b[:2]); err != nil || b[0] != 5 {
		return "", errNotSOCKS
	}
	if _, err = io.ReadFull(c, b[:b[1]]); err != nil {
		return "", err
	}
	if _, err = c.Write([]byte{5, 2}); err != nil {
		return "", err
	}
	if _, err = io.ReadFull(c, b[:2]); err != nil || b[0] != 1 {
		return "", errNotSOCKS
	}
	name := make([]byte, int(b[1])+1) // and the length of the password
	if _, err = io.ReadFull(c, name); err != nil {
		return "", err
	}
	pass := make([]byte, name[len(name)-1])
	if _, err = io.ReadFull(c, pass); err != nil {
		return "", err
	}
	user = string(name[:len(name)-1])
	if _, known := r.kind(user); !known || subtle.ConstantTimeCompare(pass, []byte(r.cfg.Pass)) != 1 {
		c.Write([]byte{1, 1}) //nolint:errcheck
		return "", errRefused
	}
	if _, err = c.Write([]byte{1, 0}); err != nil {
		return "", err
	}
	if _, err = io.ReadFull(c, b[:3]); err != nil {
		return "", err
	}
	cmd := b[1]
	if _, _, err = readAddress(c); err != nil {
		return "", err
	}
	answer := []byte{5, 0, 0, 1, 127, 0, 0, 1}
	if cmd != 3 {
		answer[1], err = 7, errRefused
	}
	if _, werr := c.Write(binary.BigEndian.AppendUint16(answer, uint16(port))); werr != nil {
		return "", werr
	}
	return user, err
}

// ask is the other side of it, towards the engine's listeners.
func (r *Relay) ask(c net.Conn) (*net.UDPAddr, error) {
	b := make([]byte, 3)
	if _, err := c.Write([]byte{5, 1, 2}); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, b[:2]); err != nil || b[0] != 5 || b[1] != 2 {
		return nil, errNotSOCKS
	}
	login := append([]byte{1, byte(len(r.cfg.User))}, r.cfg.User...)
	login = append(append(login, byte(len(r.cfg.Pass))), r.cfg.Pass...)
	if _, err := c.Write(login); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, b[:2]); err != nil || b[1] != 0 {
		return nil, errRefused
	}
	if _, err := c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, b); err != nil || b[1] != 0 {
		return nil, errRefused
	}
	_, port, err := readAddress(c)
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, err
}

// readAddress reads an address with its kind ahead of it and the port behind. text
// is how sing-box writes it.
func readAddress(c io.Reader) (host []byte, port int, err error) {
	var kind [1]byte
	if _, err = io.ReadFull(c, kind[:]); err != nil {
		return nil, 0, err
	}
	size := 0
	switch kind[0] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if _, err = io.ReadFull(c, kind[:]); err != nil {
			return nil, 0, err
		}
		size = int(kind[0])
	default:
		return nil, 0, errNotSOCKS
	}
	b := make([]byte, size+2)
	if _, err = io.ReadFull(c, b); err != nil {
		return nil, 0, err
	}
	return b[:size], int(binary.BigEndian.Uint16(b[size:])), nil
}

// splitDatagram takes a datagram with its SOCKS header apart: the address as the
// header has it, kind and port included, and what follows. An empty address is a
// header that is not one, or a piece of a datagram, which nothing sends.
func splitDatagram(b []byte) (to string, payload []byte) {
	if len(b) < 5 || b[2] != 0 {
		return "", nil
	}
	end := 0
	switch b[3] {
	case 1:
		end = 4 + 4 + 2
	case 4:
		end = 4 + 16 + 2
	case 3:
		end = 4 + 1 + int(b[4]) + 2
	default:
		return "", nil
	}
	if len(b) < end {
		return "", nil
	}
	return string(b[3:end]), b[end:]
}

// readable is an address of splitDatagram's the way the engine's log has it.
func readable(to string) string {
	host, port, err := readAddress(strings.NewReader(to))
	if err != nil {
		return ""
	}
	name := string(host)
	if to[0] != 3 {
		ip, _ := netip.AddrFromSlice(host)
		name = ip.Unmap().String()
	}
	return net.JoinHostPort(name, strconv.Itoa(port))
}

func isAddress(to string) bool { return to[0] != 3 }
