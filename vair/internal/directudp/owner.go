package directudp

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/logbuf"
	"vair/internal/osutil"
)

// Whose a datagram is.
//
// The engine asks for a socket's program once, when the first datagram comes from its
// port, and takes everything that comes from the port in the next minutes for the same
// program's. So for a socket whose route has to do with its program the relay asks
// again, about every datagram: it is held until the system's table of UDP sockets has
// been read, and a reading that began after the datagram came and finds the port with
// the socket it had before says that this socket has sent it. When another has the
// port, the engine's session is ended: the next datagram begins one, and is the
// program's it comes from.
//
// Which port that is the engine does not tell the relay; its log does. Sockets that
// begin with the same address in the same moment the log does not tell apart, and what
// one sends leaves while the ports of all are the program's. When one of them is
// closed, the relay sends a datagram of its own from the port that is free now: the
// session it comes by is that port's, and the others go on without a break.

const (
	// logWithin is how long the engine's log may take to come. Nothing leaves without
	// it.
	logWithin = 3 * time.Second
	// engineRemembers is a little more than sing-box keeps what it has found out about
	// a port: another program's datagram may be taken for the one before's that long.
	engineRemembers = 300 * time.Millisecond
	// maxAsked is how many bytes may wait for a reading of the table.
	maxAsked = 8 << 20
	// readAhead is how much of the time for readings may be taken at once.
	readAhead = 20 * time.Millisecond
	// signWithin is how long the relay's own datagram may take through the tunnel.
	signWithin = time.Second
	signLength = 32
)

// ── the engine's log ─────────────────────────────────────────────────────────

// engineLog is what the engine has said of its UDP sessions.
type engineLog struct {
	mu   sync.Mutex
	more *sync.Cond
	// Sessions by the engine's number for them, the oldest first in order.
	sessions map[string]origin
	order    []string
	// Those that have been sent here, by outbound and where they go, until their
	// connection comes.
	sent map[string]*sentHere
	// Marks are connections of the relay's own that the engine has told of, by port,
	// with how many there have been: all that was written before one is known by then.
	marks  map[uint16]int
	marked int
	since  time.Time // when the last mark that is known was begun
}

// origin is where a session comes from: a port of this computer, or a connection to
// one of the engine's own listeners, which ends with its program (tied).
type origin struct {
	port  netip.AddrPort
	tied  bool
	after time.Time // it began no earlier
}

type sentHere struct {
	from  []origin
	taken int
	last  time.Time
	again atomic.Bool // a port is among them twice, and says nothing of the others

	// Only judge touches these: whose a port turned out to be, and those that are
	// being found out about.
	is     map[netip.AddrPort]*session
	closed map[netip.AddrPort]*closedPort
}

// closedPort is a port of one of several sessions whose socket has been closed.
type closedPort struct {
	port  netip.AddrPort
	among *sentHere
	sign  string // what the relay sends from there
	kept  io.Closer
	held  []asked // what waits for the answer
	bytes int
	over  bool
}

func (l *engineLog) init() {
	l.more = sync.NewCond(&l.mu)
	l.sessions, l.sent, l.marks = map[string]origin{}, map[string]*sentHere{}, map[uint16]int{}
}

var (
	packetsMark = []byte("packet connection")
	ownMark     = []byte("[udp-own]")
)

// Heard takes a line of the engine's log, at the level "info" or a finer one. All of
// them are to come, in their order.
func (r *Relay) Heard(line []byte) {
	if bytes.Contains(line, packetsMark) || bytes.Contains(line, ownMark) {
		r.log.heard(strings.TrimSpace(logbuf.StripANSI(string(line))))
	}
}

func (l *engineLog) heard(line string) {
	_, rest, _ := strings.Cut(line, "[")
	number, rest, _ := strings.Cut(rest, " ")
	_, rest, ok := strings.Cut(rest, "] ")
	if !ok {
		return
	}
	who, what, _ := strings.Cut(rest, ": ")
	l.mu.Lock()
	defer l.mu.Unlock()
	switch from, in := strings.CutPrefix(who, "inbound/"); {
	case who == "inbound/socks[udp-own]":
		if a, ok := strings.CutPrefix(what, "inbound connection from 127.0.0.1:"); ok {
			port, _ := strconv.ParseUint(a, 10, 16)
			l.marked++
			l.marks[uint16(port)] = l.marked
			l.more.Broadcast()
		}
	case in && strings.HasPrefix(from, "tun["):
		if a, ok := strings.CutPrefix(what, "inbound packet connection from "); ok {
			if port, err := netip.ParseAddrPort(a); err == nil {
				l.remember(number, origin{port: port, after: l.since})
			}
		}
	case in && strings.Contains(what, "inbound packet connection"):
		l.remember(number, origin{tied: true, after: l.since})
	case strings.HasPrefix(who, "outbound/socks["):
		to, ok := strings.CutPrefix(what, "outbound packet connection to ")
		o, known := l.sessions[number]
		if !ok || !known {
			return
		}
		to = who[len("outbound/socks["):] + " " + to
		s := l.sent[to]
		if s == nil || time.Since(s.last) > logWithin {
			s = &sentHere{is: map[netip.AddrPort]*session{}, closed: map[netip.AddrPort]*closedPort{}}
			l.sent[to] = s
		}
		if slices.ContainsFunc(s.from, func(had origin) bool { return had.port == o.port && !o.tied }) {
			s.again.Store(true)
		}
		s.from, s.last = append(s.from, o), time.Now()
	}
}

func (l *engineLog) remember(number string, o origin) {
	if len(l.order) == 4096 {
		delete(l.sessions, l.order[0])
		l.order = append(l.order[:0:0], l.order[1:]...)
	}
	if _, known := l.sessions[number]; !known {
		l.order = append(l.order, number)
	}
	l.sessions[number] = o
}

// mark has the engine say something: a connection to its own listener. When that is
// known, everything it had said before is.
func (r *Relay) mark(answer func([]byte)) (*assoc, bool) {
	l := &r.log
	l.mu.Lock()
	had := l.marked
	l.mu.Unlock()
	began := time.Now()
	a, err := r.associate(r.cfg.Own, answer)
	if err != nil {
		r.cfg.Logf("warning", "direct UDP: the engine takes nothing: %v", err)
		return nil, false
	}
	port := uint16(a.ctl.LocalAddr().(*net.TCPAddr).Port)
	late := time.AfterFunc(logWithin, func() { l.mu.Lock(); l.more.Broadcast(); l.mu.Unlock() })
	defer late.Stop()
	l.mu.Lock()
	defer l.mu.Unlock()
	for l.marks[port] <= had && time.Since(began) < logWithin {
		l.more.Wait()
	}
	if l.marks[port] <= had {
		r.cfg.Logf("warning", "direct UDP: the engine's log does not say whose a socket is")
		a.close()
		return nil, false
	}
	if began.After(l.since) {
		l.since = began
	}
	return a, true
}

// take is where the session comes from that has been sent here by an outbound, for an
// address. Of several at once each may be any of them.
func (l *engineLog) take(tag, to string) (*sentHere, []origin) {
	l.mu.Lock()
	defer l.mu.Unlock()
	to = tag + "] " + to
	s := l.sent[to]
	if s == nil {
		return nil, nil
	}
	if s.taken++; s.taken >= len(s.from) || time.Since(s.last) > logWithin {
		delete(l.sent, to)
	}
	for k, old := range l.sent {
		if time.Since(old.last) > logWithin {
			delete(l.sent, k)
		}
	}
	return s, s.from
}

// ── the sockets ──────────────────────────────────────────────────────────────

// ownership is what is known of a session's socket.
type ownership struct {
	tied  bool                 // it is a listener's connection's
	maybe bool                 // it may be, or one of the ports'
	ports []netip.AddrPort     // one; several when the log leaves it open which
	had   [][]osutil.UDPHolder // by port: the sockets that had it first
	among *sentHere            // the sessions that began with it
	after time.Time            // the engine has looked for its program after this
	ends  bool                 // it is unproven, and is ended for another to begin
}

// findOut learns the session's port. The association that serves as the mark is the
// one its datagrams leave by.
func (s *session) findOut() bool {
	a, ok := s.relay.mark(s.answer)
	if !ok {
		return false
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		a.close()
		return false
	}
	s.own = a
	s.mu.Unlock()
	w := &s.whose
	w.tied = true
	among, from := s.relay.log.take(s.kind.Tag, readable(s.first))
	w.among = among
	for i, o := range from {
		if i == 0 || o.after.Before(w.after) {
			w.after = o.after
		}
		if o.tied {
			w.maybe = true
		} else {
			w.tied = false
			if !slices.Contains(w.ports, o.port) {
				w.ports = append(w.ports, o.port)
			}
		}
	}
	w.had = make([][]osutil.UDPHolder, len(w.ports))
	return len(from) > 0
}

type verdict int

const (
	itsOwn   verdict = iota
	unproven         // the system does not say whose the socket is
	noSocket         // it has been closed
	severals         // other programs have the port as well
	anothers         // another socket has the port
)

// open are the ports the session may have come from, by their place in the list, and
// whether that leaves more than one answer.
func (w *ownership) open(s *session) (list []int, several bool) {
	for i, port := range w.ports {
		if of := w.among.is[port]; of == s {
			return []int{i}, false
		} else if of == nil || w.among.again.Load() {
			list = append(list, i)
		}
	}
	return list, len(list) > 1 || len(list) == 1 && w.maybe
}

// now judges by a reading of the table. free are the ports without a socket.
func (s *session) now(all []osutil.UDPHolder) (v verdict, free []netip.AddrPort) {
	w := &s.whose
	open, _ := w.open(s)
	if len(open) == 0 && !w.maybe {
		return anothers, nil
	}
	for _, i := range open {
		port := w.ports[i]
		if w.among.closed[port] != nil {
			v, free = max(v, noSocket), append(free, port) // the relay may have it now
			continue
		}
		have := osutil.HoldersOf(all, port)
		switch {
		case len(have) == 0 && w.had[i] == nil && !s.relay.asks.isLocal(port.Addr()):
			// Another device's, or a container's, that this computer passes on.
		case len(have) == 0:
			v, free = max(v, noSocket), append(free, port)
		case w.had[i] != nil:
			if !sameSockets(w.had[i], have) {
				return anothers, nil
			}
		default:
			one := s.atFirst(have)
			if one == itsOwn {
				w.had[i] = have
			}
			v = max(v, one)
		}
	}
	return v, free
}

// atFirst judges the sockets a session begins with.
func (s *session) atFirst(have []osutil.UDPHolder) (v verdict) {
	theirs := 0
	for _, h := range have {
		switch path := s.relay.cfg.Program(h); {
		case path == "" && !s.relay.asks.proven(h, s.whose.after):
			v = unproven
		case path != "" && !s.kind.Program(path):
			theirs++
		}
	}
	switch {
	case theirs == len(have):
		return anothers
	case theirs > 0:
		return severals
	}
	return v
}

func sameSockets(a, b []osutil.UDPHolder) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(h osutil.UDPHolder) bool { return !slices.ContainsFunc(b, h.Same) })
}

// owners holds the datagrams that wait for a reading of the table.
type owners struct {
	mu     sync.Mutex
	come   *sync.Cond
	closed bool
	wait   []asked
	bytes  int
	// Sockets of programs the system does not name, with when they were first seen. The
	// engine, which may see more, has named the program: if the socket has been there
	// since before it looked, it is the one it saw.
	seen map[osutil.UDPHolder]time.Time
	// What the relay has sent through the tunnel itself.
	signs map[string]*closedPort
	// Whether addresses are this computer's, for a second: Windows takes ten
	// milliseconds to say so. Only judge touches it.
	local     map[netip.Addr]bool
	localTill time.Time
}

// asked is a datagram of a session's; the relay's own that has come by one, when closed
// is set; and without a session, the end of the wait for that.
type asked struct {
	s        *session
	datagram []byte
	closed   *closedPort
}

func (o *owners) init() {
	o.come = sync.NewCond(&o.mu)
	o.seen, o.signs = map[osutil.UDPHolder]time.Time{}, map[string]*closedPort{}
}

func (o *owners) add(s *session, datagram []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.bytes+len(datagram) > maxAsked {
		return
	}
	o.wait, o.bytes = append(o.wait, asked{s: s, datagram: bytes.Clone(datagram)}), o.bytes+len(datagram)
	o.come.Signal()
}

// arrived takes a datagram that is the relay's own.
func (o *owners) arrived(s *session, payload []byte) bool {
	if len(payload) != signLength {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	c := o.signs[string(payload)]
	if c != nil {
		o.wait = append(o.wait, asked{s: s, closed: c})
		o.come.Signal()
	}
	return c != nil
}

func (o *owners) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	o.come.Signal()
}

func (o *owners) isLocal(a netip.Addr) bool {
	if now := time.Now(); now.After(o.localTill) {
		o.local, o.localTill = map[netip.Addr]bool{}, now.Add(time.Second)
	}
	is, known := o.local[a]
	if !known {
		is = osutil.IsLocal(a)
		o.local[a] = is
	}
	return is
}

// next are the datagrams that have come, once there are any.
func (o *owners) next() (list []asked, ok bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for len(o.wait) == 0 && !o.closed {
		o.come.Wait()
	}
	list, o.wait, o.bytes = o.wait, nil, 0
	return list, !o.closed
}

// proven reports whether the engine has looked for the program of a session, which
// began after a time, while h was there already.
func (o *owners) proven(h osutil.UDPHolder, after time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	h.Local = netip.AddrPort{}
	at, known := o.seen[h]
	if !known {
		if len(o.seen) >= 4096 {
			clear(o.seen)
		}
		o.seen[h] = time.Now()
		return false
	}
	return after.After(at.Add(engineRemembers))
}

// judge passes on what waits, in its order.
func (r *Relay) judge() {
	var paid time.Time // until when the readings so far are to last
	for {
		list, ok := r.asks.next()
		if !ok {
			return
		}
		ports := map[uint16]bool{}
		for _, a := range list {
			if a.closed != nil {
				for _, h := range a.closed.held {
					h.s.whose.wants(ports)
				}
			} else {
				a.s.whose.wants(ports)
			}
		}
		began := time.Now()
		all, err := r.cfg.Sockets(ports)
		took := time.Since(began)
		if err != nil {
			r.cfg.Logf("warning", "direct UDP: the system does not say who has a port: %v", err)
			all = nil // and nothing leaves
		}
		again := false
		var pass func(a asked)
		pass = func(a asked) {
			if a.closed != nil {
				for _, h := range r.found(a.closed, a.s) {
					pass(h)
				}
				return
			}
			if err != nil {
				return
			}
			v, free := a.s.now(all)
			if v == noSocket && !again {
				// Linux gives the table in pieces, and a socket can slip between two.
				again = true
				if more, err := r.cfg.Sockets(ports); err == nil {
					all = more
					v, free = a.s.now(all)
				}
			}
			a.s.judged(a, v, free)
		}
		for _, a := range list {
			pass(a)
		}
		// Under a flow of datagrams no more than a quarter of the time goes here; one
		// that comes now and then does not wait.
		if paid.Before(began) {
			paid = began
		}
		paid = paid.Add(4 * took)
		if rest := time.Until(paid) - readAhead; rest > 0 {
			time.Sleep(rest)
		}
	}
}

func (w *ownership) wants(ports map[uint16]bool) {
	for _, p := range w.ports {
		ports[p.Port()] = true
	}
}

func (s *session) judged(a asked, v verdict, free []netip.AddrPort) {
	to, payload := splitDatagram(a.datagram)
	_, several := s.whose.open(s)
	switch {
	case v == itsOwn:
		s.pass(to, payload, a.datagram)
	case v == noSocket && several && s.relay.askWhose(free[0], a):
		// It waits until it is known whether the port was this session's.
	case v == anothers, several && v != unproven:
		// The next datagram begins a session, which is its own program's.
		s.close()
	case v == unproven:
		if !s.whose.ends {
			s.whose.ends = true
			go s.beginAgain()
		}
	case s.kind.All && !s.kind.Held:
		// It may be anybody's, and the rules are asked about it as about anybody's.
		s.look(to, payload, a.datagram)
	}
}

// askWhose finds out which of several sessions a free port was: the engine puts what
// comes from there into that one. a waits for it.
func (r *Relay) askWhose(port netip.AddrPort, a asked) bool {
	among := a.s.whose.among
	if among.again.Load() {
		return false
	}
	c := among.closed[port]
	if c == nil {
		sign := make([]byte, signLength)
		rand.Read(sign) //nolint:errcheck
		c = &closedPort{port: port, among: among, sign: string(sign)}
		among.closed[port] = c
		r.asks.expect(c)
		var err error
		if c.kept, err = r.cfg.SendFrom(port, signTo(port, a.s.first), sign); err != nil {
			r.found(c, nil)
			return false // somebody has the port already
		}
		time.AfterFunc(signWithin, func() { r.asks.late(c) })
	}
	if !c.over && c.bytes+len(a.datagram) <= maxAsked {
		c.held, c.bytes = append(c.held, a), c.bytes+len(a.datagram)
	}
	return !c.over
}

// found takes note of whose a port was, nil when that did not come out, and returns
// what has waited for it.
func (r *Relay) found(c *closedPort, s *session) []asked {
	if c.over {
		return nil
	}
	c.over = true
	r.asks.forget(c)
	if c.kept != nil {
		c.kept.Close()
	}
	if s != nil && s.whose.among == c.among {
		c.among.is[c.port] = s
		delete(c.among.closed, c.port)
	}
	held := c.held
	c.held = nil
	return held
}

func (o *owners) expect(c *closedPort) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.signs[c.sign] = c
}

func (o *owners) forget(c *closedPort) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.signs, c.sign)
}

func (o *owners) late(c *closedPort) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.wait = append(o.wait, asked{closed: c})
	o.come.Signal()
}

// signTo is where the relay's own datagram is addressed. It goes no further than the
// relay, whatever it says; had the engine ended the session meanwhile, it would be the
// address the program has written to itself, or one that stands for no name.
func signTo(port netip.AddrPort, first string) netip.AddrPort {
	if a, err := netip.ParseAddrPort(readable(first)); err == nil && a.Addr().Is4() == port.Addr().Is4() {
		return a
	}
	if port.Addr().Is4() {
		return netip.MustParseAddrPort("198.19.255.254:9")
	}
	return netip.MustParseAddrPort("[fc00:3fff:ffff::1]:9")
}

func sendFrom(port, to netip.AddrPort, datagram []byte) (io.Closer, error) {
	c, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(port), net.UDPAddrFromAddrPort(to))
	if err != nil {
		return nil, err
	}
	if _, err = c.Write(datagram); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// beginAgain ends the session once a new one tells more: one the engine has looked
// for the program of while the socket was known to be there.
func (s *session) beginAgain() {
	time.Sleep(engineRemembers + 50*time.Millisecond)
	if a, ok := s.relay.mark(func([]byte) {}); ok {
		a.close()
	}
	s.close()
}
