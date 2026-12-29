package core

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/enginecfg"
)

// The road to the last server of a chain, and another one under the same
// connections.
//
// A last server that knows its client by keys (enginecfg.Roams) has an engine of
// its own here. That engine sends its packets to a SOCKS port of Vair's, and Vair
// gives them to the engine that has the servers before it. When those are replaced,
// the packets begin to come to the last server from elsewhere, and it goes on: to
// the sites, and to the programs, nothing has happened.
//
// A packet is sealed for the last server, which takes each one once. So nothing is
// lost by sending one twice: over both roads while one of them is in question, and
// over the new one what the old one has left without an answer.
//
// The road is only ever as long as it was asked to be. What takes the place of the
// servers before the last is other servers, never nothing: the last one would see the
// user's own address.

// road is one port, and what is behind it.
type road struct {
	ln    net.Listener
	key   string // exitKey of the engine in front of it
	login enginecfg.Login
	exit  []string // the last server's addresses; packets for others are not carried

	trying atomic.Bool // tries has any
	mu     sync.Mutex
	now    *leg   // the servers that have the road
	left   []*leg // and those before them, for what is still on its way back
	tries  map[*leg]*roadTrial
	flows  map[*roadFlow]struct{}
	closed bool
}

// roadTrial is a road being tried.
type roadTrial struct {
	alone bool // nothing is sent over the present one meanwhile
	once  sync.Once
	heard chan struct{} // closed when the last server has answered over it
}

func openRoad(now *leg, exit []string) (*road, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r := &road{
		ln: ln, login: enginecfg.Login{User: proxyAuthUser, Pass: proxyAuthPass}, now: now,
		tries: map[*leg]*roadTrial{}, flows: map[*roadFlow]struct{}{},
	}
	for _, host := range exit {
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String() // as socksAddr writes it
		}
		r.exit = append(r.exit, host)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			go r.serve(c)
		}
	}()
	return r, nil
}

func (r *road) port() int { return r.ln.Addr().(*net.TCPAddr).Port }

// close ends it, with the engines that have it. One that is only being tried is its
// plan's (besideLeg).
func (r *road) close() {
	r.ln.Close()
	r.mu.Lock()
	r.closed = true
	flows, legs := r.flows, append(r.left, r.now)
	r.flows, r.left = nil, nil
	r.mu.Unlock()
	for f := range flows {
		f.close()
	}
	var wg sync.WaitGroup
	for _, l := range legs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.stop()
		}()
	}
	wg.Wait()
}

// has is what has the road now.
func (r *road) has() *leg {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now
}

// servers are the addresses that are dialled for it.
func (r *road) servers() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := slices.Clone(r.now.servers)
	for _, l := range r.left {
		out = append(out, l.servers...)
	}
	for l := range r.tries {
		out = append(out, l.servers...)
	}
	return out
}

// try has the packets go over l too, or over l alone.
func (r *road) try(l *leg, alone bool) *roadTrial {
	t := &roadTrial{alone: alone, heard: make(chan struct{})}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tries[l] = t
	r.spread()
	return t
}

// withdraw ends a trial.
func (r *road) withdraw(l *leg) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tries[l] != nil {
		delete(r.tries, l)
		r.spread()
	}
}

// take gives the road to l. What was there before is listened to until leave.
func (r *road) take(l *leg) (was *leg) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.tries, l)
	was, r.now = r.now, l
	r.left = append(r.left, was)
	r.spread()
	return was
}

func (r *road) leave(l *leg) {
	r.mu.Lock()
	r.left = slices.DeleteFunc(r.left, func(have *leg) bool { return have == l })
	r.spread()
	r.mu.Unlock()
	l.stop()
}

// tried reports whether another road is being tried.
func (r *road) tried() bool { return r.trying.Load() }

// heardSince reports whether the exit has answered over the servers that have the
// road since at.
func (r *road) heardSince(at time.Time) bool {
	return programStart.Add(time.Duration(r.has().heard.Load())).After(at)
}

// ways are the legs that are listened to, and whether each is sent to. mu is held.
func (r *road) ways() map[*leg]bool {
	alone := false
	for _, t := range r.tries {
		alone = alone || t.alone
	}
	out := map[*leg]bool{r.now: !alone}
	for _, l := range r.left {
		out[l] = false
	}
	for l, t := range r.tries {
		out[l] = t.alone || !alone
	}
	return out
}

// spread tells every flow. mu is held.
func (r *road) spread() {
	r.trying.Store(len(r.tries) > 0)
	ways := r.ways()
	for f := range r.flows {
		f.use(ways)
	}
}

// heard is called for every packet that has come back over l.
func (r *road) heard(l *leg) {
	l.heard.Store(int64(sinceStart()))
	if !r.trying.Load() {
		return
	}
	r.mu.Lock()
	t := r.tries[l]
	r.mu.Unlock()
	if t != nil {
		t.once.Do(func() { close(t.heard) })
	}
}

// ── the port ─────────────────────────────────────────────────────────────────

// serve is one connection of the last server's engine: a UDP association, for as
// long as the connection is open.
func (r *road) serve(c net.Conn) {
	defer c.Close()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer front.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	if err := acceptAssociation(c, r.login, front.LocalAddr().(*net.UDPAddr).Port); err != nil {
		vlog("warning", "the road to the exit: %v", err)
		return
	}
	c.SetDeadline(time.Time{}) //nolint:errcheck

	front.SetReadBuffer(roadBuffer) //nolint:errcheck
	f := &roadFlow{of: r, front: front, ways: map[*leg]*roadWay{}}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.flows[f] = struct{}{}
	f.use(r.ways())
	r.mu.Unlock()
	go f.carry()
	io.Copy(io.Discard, c) //nolint:errcheck // until the engine is done with it
	r.mu.Lock()
	delete(r.flows, f)
	r.mu.Unlock()
	f.close()
}

// acceptAssociation is a SOCKS5 server's side of a UDP ASSOCIATE with a login, up to
// the answer that names port. It takes nothing else.
func acceptAssociation(c net.Conn, login enginecfg.Login, port int) error {
	b := make([]byte, 512)
	read := func(n int) ([]byte, error) {
		_, err := io.ReadFull(c, b[:n])
		return b[:n], err
	}
	say := func(what ...byte) { c.Write(what) } //nolint:errcheck // the next read fails
	h, err := read(2)
	if err != nil {
		return err
	}
	if h[0] != 5 {
		return errors.New("not SOCKS5")
	}
	methods, err := read(int(h[1]))
	if err != nil {
		return err
	}
	if !slices.Contains(methods, 2) {
		say(5, 0xFF)
		return errors.New("no login offered")
	}
	say(5, 2)
	word := func(before int) (string, error) {
		h, err := read(before + 1)
		if err != nil {
			return "", err
		}
		s, err := read(int(h[before]))
		return string(s), err
	}
	user, err := word(1)
	if err != nil {
		return err
	}
	pass, err := word(0)
	if err != nil {
		return err
	}
	if user != login.User || pass != login.Pass {
		say(1, 1)
		return errors.New("a wrong login")
	}
	say(1, 0)
	if h, err = read(4); err != nil {
		return err
	}
	cmd, kind := h[1], h[3]
	size := map[byte]int{1: 4, 4: 16}[kind]
	if kind == 3 {
		if h, err = read(1); err != nil {
			return err
		}
		size = int(h[0])
	}
	if _, err = read(size + 2); err != nil {
		return err
	}
	if cmd != 3 {
		say(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)
		return errors.New("only UDP goes over it")
	}
	say(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 127, 0, 0, 1}, uint16(port))...)
	return nil
}

// ── the packets ──────────────────────────────────────────────────────────────

const (
	// A burst of a fast download waits here: with the system's default, a small
	// part of it was lost each time.
	roadBuffer = 4 << 20
	// So many packets without an answer are kept, to be sent again over another
	// road.
	roadUnsaid = 512
	// An engine that does not take the association is asked again after this long.
	roadAgain = 200 * time.Millisecond
)

// roadFlow is one association: a socket of the last server's engine.
type roadFlow struct {
	of     *road
	front  *net.UDPConn
	client atomic.Pointer[netip.AddrPort] // the engine's
	to     []byte                         // the head of a packet that has been let through; carry's own

	mu   sync.Mutex
	ways map[*leg]*roadWay
	over bool
	// What has been sent since the last answer: so many of the packets, the oldest
	// first. The rest are there for their memory.
	packets [][]byte
	unsaid  int
	waiting atomic.Bool // there are some
}

// roadWay is the same association with the engine of one road.
type roadWay struct {
	on    *leg
	sends bool
	conn  *net.UDPConn // nil until that engine has taken it
	asked net.Conn
	over  bool
}

// use has the flow use ways from now on: legs, and whether each is sent to.
func (f *roadFlow) use(ways map[*leg]bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.over {
		return
	}
	for l, w := range f.ways {
		if _, stays := ways[l]; !stays {
			w.end()
			delete(f.ways, l)
		}
	}
	for l, sends := range ways {
		w := f.ways[l]
		if w == nil {
			w = &roadWay{on: l, sends: sends}
			f.ways[l] = w
			go f.join(w)
			continue
		}
		begins := sends && !w.sends
		if w.sends = sends; begins {
			f.again(w)
		}
	}
}

// again sends what has had no answer. mu is held.
func (f *roadFlow) again(w *roadWay) {
	if w.conn == nil {
		return // join does
	}
	for _, b := range f.packets[:f.unsaid] {
		w.conn.Write(b) //nolint:errcheck
	}
}

// keep adds a packet to them. mu is held.
func (f *roadFlow) keep(b []byte) {
	if f.unsaid == roadUnsaid { // the older half goes
		f.packets = append(slices.Clone(f.packets[roadUnsaid/2:]), f.packets[:roadUnsaid/2]...)
		f.unsaid = roadUnsaid / 2
	}
	if f.unsaid == len(f.packets) {
		f.packets = append(f.packets, nil)
	}
	f.packets[f.unsaid] = append(f.packets[f.unsaid][:0], b...)
	f.unsaid++
	f.waiting.Store(true)
}

func (f *roadFlow) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.over = true
	f.front.Close()
	for _, w := range f.ways {
		w.end()
	}
}

// end closes it. mu is held.
func (w *roadWay) end() {
	w.over = true
	if w.conn != nil {
		w.conn.Close()
		w.asked.Close()
	}
}

// join opens the way, and opens it again when the engine ends it.
func (f *roadFlow) join(w *roadWay) {
	hello := []byte{5, 1, 2, 1, byte(len(f.of.login.User))}
	hello = append(hello, f.of.login.User...)
	hello = append(hello, byte(len(f.of.login.Pass)))
	hello = append(hello, f.of.login.Pass...)
	// has says what the way has from now on, and reports whether it is wanted.
	has := func(asked net.Conn, conn *net.UDPConn) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		if w.over {
			return false
		}
		if w.asked, w.conn = asked, conn; conn != nil && w.sends {
			f.again(w)
		}
		return true
	}
	for {
		asked, conn, err := openAssociation(w.on.socks, hello)
		if err == nil {
			wanted := has(asked, conn)
			if wanted {
				go f.answers(w.on, conn)
				io.Copy(io.Discard, asked) //nolint:errcheck // until the engine, or end, closes it
			}
			conn.Close()
			asked.Close()
		}
		if !has(nil, nil) {
			return
		}
		time.Sleep(roadAgain)
	}
}

// openAssociation asks the engine at a SOCKS port for an association.
func openAssociation(port int, hello []byte) (asked net.Conn, conn *net.UDPConn, err error) {
	asked, err = net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return nil, nil, err
	}
	to, err := socksAssociate(asked, hello)
	if err == nil {
		conn, err = net.DialUDP("udp", nil, to)
	}
	if err != nil {
		asked.Close()
		return nil, nil, err
	}
	conn.SetReadBuffer(roadBuffer) //nolint:errcheck
	return asked, conn, nil
}

// carry takes the packets of the last server's engine to the roads. Only that
// engine's: the first to send has the flow. And only to the last server: any
// program of this computer could send to the port, and it would be a proxy without a
// login.
func (f *roadFlow) carry() {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := f.front.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(time.Millisecond)
			continue
		}
		if !f.isForTheExit(buf[:n]) {
			continue
		}
		if c := f.client.Load(); c == nil {
			f.client.Store(&from)
		} else if *c != from {
			continue
		}
		f.mu.Lock()
		f.keep(buf[:n])
		for _, w := range f.ways {
			if w.sends && w.conn != nil {
				w.conn.Write(buf[:n]) //nolint:errcheck
			}
		}
		f.mu.Unlock()
	}
}

func (f *roadFlow) isForTheExit(b []byte) bool {
	if len(f.to) > 0 && len(b) > len(f.to) && string(b[:len(f.to)]) == string(f.to) {
		return true
	}
	if len(b) < 4 {
		return false
	}
	dest, size, state := socksAddr(b[3:])
	if state != spyFound {
		return false
	}
	host, _, err := net.SplitHostPort(dest)
	if err != nil || !slices.Contains(f.of.exit, host) {
		return false
	}
	f.to = slices.Clone(b[:3+size])
	return true
}

// answers brings back what comes over one way.
func (f *roadFlow) answers(l *leg, conn *net.UDPConn) {
	buf := make([]byte, 64<<10)
	for {
		n, err := conn.Read(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(10 * time.Millisecond) // the engine's port is gone; join notices
			continue
		}
		f.of.heard(l)
		if f.waiting.Swap(false) {
			f.mu.Lock()
			f.unsaid = 0
			f.mu.Unlock()
		}
		if to := f.client.Load(); to != nil {
			f.front.WriteToUDPAddrPort(buf[:n], *to) //nolint:errcheck
		}
	}
}
