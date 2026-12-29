package core

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A connection that has had no answer yet, and two servers to ask.
//
// A program that opens a TLS connection sends its ClientHello and waits. Until
// the first byte comes back nothing has been said that could not be said again,
// so when the present server hesitates and another is known to answer
// (legSwitch.offer), the other is asked the same: whoever answers first has the
// connection, and a suspicion that was wrong costs nothing. From the first answer
// on it belongs to that server.
//
// Not asked twice is what could count twice: a plain request, and a TLS one that
// carries data already (early data). When nothing of it has been sent yet, it goes
// to the server that answers instead. Our own check is never asked of another: it
// is there to tell which server is silent.
//
// The site can see the same ClientHello from the addresses of both servers, so a
// connection is asked of another only after a check of ours was left unanswered.

const (
	// More than a request to the proxy and a ClientHello take.
	openingMost = 16 << 10
	// An engine has taken a request in a fraction of it, or waits for its server.
	engineTakes = 200 * time.Millisecond
	// It ends one that the rules refuse sooner than any server could answer.
	refusalTakes = 5 * time.Millisecond
)

// opening stands between a program and the engine for its connection. One
// goroutine reads from it and one writes to it. mu is taken after legSwitch.mu,
// never before.
type opening struct {
	net.Conn // to the engine of the server it began with; changed by useLaid, under mu
	to       *legSwitch
	r        *relay
	port     func(*leg) int

	// has is the connection it goes on over, once that is settled; decided is
	// closed then. first is what has come over it already, for Read.
	has     atomic.Pointer[net.Conn]
	decided chan struct{}
	first   []byte

	mu      sync.Mutex
	change  *sync.Cond
	settled bool
	closed  bool
	left    bool // the server it began with is out of it

	said  []byte    // all the program has sent
	head  int       // of it: the request to the proxy; 0 until it is whole
	login int       // of that: what comes before the request of a SOCKS client
	dest  string    // where it goes
	again bool      // the rest is one ClientHello (soleHello), and not our check's
	spoke time.Time // when it last said anything
	asked time.Time // and when, after the request to the proxy, it first did
	timer *time.Timer

	reply   []byte // the proxy's own answer
	replied bool   // it is whole: the connection is made
	ahead   []byte // what has come over a laid tunnel already, for Read
	laid    bool   // it goes over one

	other     *leg // the server asked besides; nil again when that has failed
	otherConn net.Conn
	moved     *leg // the one it has gone over to
}

func newOpening(engine net.Conn, to *legSwitch, r *relay, port func(*leg) int) *opening {
	o := &opening{Conn: engine, to: to, r: r, port: port, decided: make(chan struct{})}
	o.change = sync.NewCond(&o.mu)
	r.opening.Store(o)
	return o
}

// ── what the program sends ───────────────────────────────────────────────────

func (o *opening) Write(p []byte) (int, error) {
	if c := o.has.Load(); c != nil {
		return (*c).Write(p)
	}
	a := o.to.advise(o.r)
	o.mu.Lock()
	if o.settled {
		o.mu.Unlock()
		<-o.decided
		return o.Write(p)
	}
	o.said, o.spoke = append(o.said, p...), time.Now()
	whole, laid := len(p), o.laid
	o.sort(a)
	if o.laid && !laid {
		p = p[len(p)-(len(o.said)-o.head):] // the request has been made there
	}
	if o.settled {
		o.mu.Unlock()
		if len(p) == 0 {
			return whole, nil
		}
		n, err := o.Conn.Write(p)
		return whole - len(p) + n, err
	}
	if !o.left && len(p) > 0 {
		o.Conn.Write(p) //nolint:errcheck // Read finds out, and there may be another
	}
	if o.otherConn != nil {
		o.otherConn.Write(p) //nolint:errcheck // and so does askOther
	} else if o.left {
		for !o.settled && !o.closed && o.other != nil {
			o.change.Wait() // it is sent on with the rest
		}
	}
	lost := o.closed || o.left && !o.settled && o.other == nil
	o.mu.Unlock()
	if lost {
		return 0, net.ErrClosed
	}
	return whole, nil
}

// sort looks at what has been said, the last of which has not been sent yet, and
// settles what cannot be asked twice. mu is held.
func (o *opening) sort(a advice) {
	if o.left {
		return
	}
	if o.head == 0 {
		var state int
		o.dest, o.head, o.login, state = proxyHead(o.said)
		switch {
		case state == spyNot && a.once != nil && o.isRequest(a):
			o.leave(a.once)
		case state == spyNot || state == spyNeedMore && len(o.said) > openingMost:
			o.keep()
		}
		if state != spyFound {
			return
		}
		if a.laid != nil {
			o.useLaid(a.laid.take(o.said[:o.head]))
		}
		if a.next != nil {
			time.AfterFunc(engineTakes, func() { o.askToo(a.next) })
		}
	}
	rest := o.said[o.head:]
	if len(rest) == 0 {
		return
	}
	began := o.asked.IsZero()
	if began {
		o.asked = time.Now()
	}
	state := soleHello(rest)
	switch {
	case state == spyNeedMore && len(rest) <= openingMost:
	case a.isCheck(o.dest, rest):
		if a.unproven && began {
			o.leave(a.once) // it is about the server in use
		} else {
			o.keep()
		}
	case state == spyNot && (!began || a.once == nil):
		o.keep()
	case state == spyNot:
		o.leave(a.once)
	default:
		o.again = true
		o.noteTLS()
		if a.next != nil {
			o.ask(a.next)
		}
		o.timer = time.AfterFunc(a.patience+10*time.Millisecond, func() {
			if o.to.suspect(time.Now()) {
				autoKick()
			}
		})
	}
}

// isRequest reports whether what a program has said is a plain request to an HTTP
// proxy, the first on its connection and not our check's. mu is held.
func (o *opening) isRequest(a advice) bool {
	name, state := payloadName(o.said)
	return o.port(o.r.on.Load()) == o.r.on.Load().http && state == spyFound && name != "" && !a.isCheck("", o.said)
}

func (o *opening) CloseWrite() error {
	o.mu.Lock()
	if !o.settled && !o.left {
		o.keep()
	}
	settled := o.settled
	o.mu.Unlock()
	if !settled {
		return o.Close() // the program does not wait for the answer
	}
	<-o.decided
	if t, ok := (*o.has.Load()).(*net.TCPConn); ok {
		return t.CloseWrite()
	}
	return nil
}

func (o *opening) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	if o.timer != nil {
		o.timer.Stop()
	}
	if o.otherConn != nil {
		o.otherConn.Close()
	}
	o.change.Broadcast()
	return o.Conn.Close()
}

// ── what comes back ──────────────────────────────────────────────────────────

func (o *opening) Read(p []byte) (int, error) {
	if c := o.has.Load(); c != nil {
		if len(o.first) > 0 {
			n := copy(p, o.first)
			o.first = o.first[n:]
			return n, nil
		}
		return (*c).Read(p)
	}
	o.mu.Lock()
	conn, n, err := o.Conn, copy(p, o.ahead), error(nil)
	o.ahead = o.ahead[n:]
	if n == 0 {
		o.mu.Unlock()
		n, err = conn.Read(p)
		o.mu.Lock()
	}
	answer, refused := false, n == 0
	switch {
	case !o.settled && o.Conn != conn:
		o.mu.Unlock()
		return o.Read(p) // it goes over a tunnel now, which answers all of it
	case o.settled:
		o.mu.Unlock()
		<-o.decided
		if *o.has.Load() == conn {
			return n, err
		}
		return o.Read(p) // what the slower one said is dropped
	case n > 0 && !o.replied:
		whole, ok := proxyReply(append(bytes.Clone(o.reply), p[:n]...))
		if refused = whole > 0 && !ok; !refused {
			o.reply = append(o.reply, p[:n]...)
			o.replied = whole > 0
			answer = o.replied && whole < len(o.reply)
		}
	case n > 0:
		answer = true
	}
	if answer {
		had := time.Since(o.asked)
		if o.asked.IsZero() {
			had = 0
		}
		o.keep()
		o.mu.Unlock()
		o.to.answered(o.r, had)
		return n, err
	}
	o.mu.Unlock()
	if !refused {
		return n, err
	}
	if o.elsewhere() {
		return o.Read(p)
	}
	o.mu.Lock()
	if !o.settled {
		o.keep()
	}
	o.mu.Unlock()
	if <-o.decided; *o.has.Load() != o.Conn {
		return o.Read(p) // another has taken it this moment
	}
	return n, err
}

// elsewhere is called when the server it began with has ended it without an
// answer. That is the site's doing, or the server is gone: the connection is held
// until the server has answered a question of ours or another has the connection.
// It reports whether another has.
func (o *opening) elsewhere() bool {
	since := time.Now()
	o.mu.Lock()
	can, asked, took := !o.closed && (o.left || o.again || !o.replied && o.head > 0), o.asked, since.Sub(o.spoke)
	var tried *leg
	laid := o.laid && !o.settled && !o.closed && !o.left && (o.again || o.asked.IsZero())
	if laid { // it was over before it was used, which tells nothing of the server
		o.left, tried = true, o.r.on.Load()
		o.ask(tried)
	}
	o.mu.Unlock()
	if !laid && (!can || !o.to.hungUp(o.r, asked, took)) {
		return false
	}
	for {
		next, wait := o.to.instead(o.r, since)
		o.mu.Lock()
		switch {
		case o.settled:
			o.mu.Unlock()
			<-o.decided
			return *o.has.Load() != o.Conn
		case o.closed, time.Since(since) > checkWithin:
			wait = false
		case o.other != nil:
			wait = true
		case next != nil && next != tried:
			o.left, tried, wait = true, next, true
			o.ask(next)
		case next != nil:
			wait = false
		}
		o.mu.Unlock()
		if !wait {
			return false
		}
		select {
		case <-o.decided:
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// ── the other server ─────────────────────────────────────────────────────────

// askToo has l asked beside the server it is on, when there is anything to ask: a
// ClientHello, or the request itself when the engine has not taken it. It reports
// whether there was.
func (o *opening) askToo(l *leg) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.again && (o.head == 0 || o.replied) {
		return false
	}
	o.ask(l)
	return true
}

// goOver takes it to l from a server that is over, and reports whether it could:
// not when it has had an answer there already. legSwitch.mu is held.
func (o *opening) goOver(l *leg) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.settled {
		return o.moved == l
	}
	if o.closed || o.head == 0 || !o.again && !o.asked.IsZero() {
		return false
	}
	if !o.left {
		o.leave(l)
	}
	return true
}

// canGoOver is what goOver would say. legSwitch.mu is held.
func (o *opening) canGoOver() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return !o.settled && !o.closed && o.head > 0 && (o.again || o.asked.IsZero())
}

// leave has l asked instead of the server it began with. mu is held.
func (o *opening) leave(l *leg) {
	o.left = true
	o.ask(l)
	o.Conn.Close()
}

// ask puts to l what the program has said. mu is held.
func (o *opening) ask(l *leg) {
	if o.other != nil || o.settled || o.closed {
		return
	}
	o.other = l
	go o.askOther(l, bytes.Clone(o.said[:o.head]), o.login)
}

func (o *opening) askOther(l *leg, head []byte, login int) {
	if len(head) == 0 { // a plain request, which has not been sent yet
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(o.port(l))), time.Second)
		if err != nil {
			o.failed(nil)
			return
		}
		if o.mu.Lock(); o.settled || o.closed {
			o.mu.Unlock()
			conn.Close()
			return
		}
		o.moveTo(l, conn, nil)
		return
	}
	conn, reply, err := askEngine(o.port(l), head, login)
	if err != nil {
		o.failed(nil)
		return
	}
	whole, _ := proxyReply(reply)
	o.mu.Lock()
	if o.settled || o.closed { // and what was said is gone
		o.mu.Unlock()
		conn.Close()
		return
	}
	rest := o.said[o.head:]
	switch {
	case !o.replied: // the first engine has not even taken the request
		o.moveTo(l, conn, reply[min(len(o.reply), len(reply)):])
		return
	case o.left:
		o.moveTo(l, conn, reply[whole:])
		return
	case len(rest) == 0:
		o.mu.Unlock()
		o.failed(conn) // there is nothing to ask yet
		return
	}
	o.otherConn = conn
	conn.Write(rest) //nolint:errcheck // the end of it is read below
	o.mu.Unlock()

	buf := make([]byte, 16<<10)
	n, _ := conn.Read(buf)
	if n == 0 {
		o.failed(conn)
		return
	}
	o.mu.Lock()
	if o.settled || o.closed {
		o.mu.Unlock()
		conn.Close()
		return
	}
	o.said = nil // it has had that
	o.moveTo(l, conn, buf[:n])
}

func (o *opening) failed(conn net.Conn) {
	if conn != nil {
		conn.Close()
	}
	o.mu.Lock()
	o.other, o.otherConn = nil, nil
	o.change.Broadcast()
	o.mu.Unlock()
}

// moveTo settles it on conn, over l, which is sent what it has not had yet, and
// has already said first. mu is held, and released.
func (o *opening) moveTo(l *leg, conn net.Conn, first []byte) {
	if len(o.said) > o.head {
		conn.Write(o.said[o.head:]) //nolint:errcheck // Read finds out
	}
	o.settle()
	o.otherConn, o.moved = conn, l // Close ends it too
	o.first = first
	o.Conn.Close()
	o.mu.Unlock()
	o.to.rehome(o.r, l) // before a byte of it is counted
	o.has.Store(&conn)
	close(o.decided)
}

// keep settles it on the server it began with. mu is held.
func (o *opening) keep() {
	if o.otherConn != nil {
		o.otherConn.Close()
	}
	o.settle()
	o.has.Store(&o.Conn)
	close(o.decided)
}

func (o *opening) settle() {
	o.settled, o.said, o.reply = true, nil, nil
	if o.timer != nil {
		o.timer.Stop()
	}
	o.change.Broadcast()
}

// askEngine makes a request to a proxy again, with the login it was made with. It
// returns what the proxy has answered, and what may have come after that.
func askEngine(port int, head []byte, login int) (conn net.Conn, reply []byte, err error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return nil, nil, err
	}
	conn = c
	defer func() {
		if err != nil {
			c.Close() // conn is nil by now
		}
	}()
	conn.SetDeadline(time.Now().Add(checkWithin)) //nolint:errcheck
	if login > 0 {
		// Step by step, as a client does: the greeting, the name and password.
		greeting := 2 + int(head[1])
		for _, say := range [][]byte{head[:greeting], head[greeting:login]} {
			if len(say) == 0 {
				continue
			}
			b := make([]byte, 2)
			if _, err = conn.Write(say); err == nil {
				_, err = io.ReadFull(conn, b)
			}
			if err != nil {
				return nil, nil, err
			}
			reply = append(reply, b...)
		}
	}
	if _, err = conn.Write(head[login:]); err != nil {
		return nil, nil, err
	}
	buf := make([]byte, 4<<10)
	for {
		n, rerr := conn.Read(buf)
		reply = append(reply, buf[:n]...)
		whole, ok := proxyReply(reply)
		switch {
		case whole > 0 && ok:
			conn.SetDeadline(time.Time{}) //nolint:errcheck
			return conn, reply, nil
		case whole > 0:
			err = errors.New("the request is refused")
		case rerr != nil:
			err = rerr
		case len(reply) > openingMost:
			err = errors.New("no end to the answer")
		default:
			continue
		}
		return nil, nil, err
	}
}

// ── reading along ────────────────────────────────────────────────────────────

// proxyHead finds where a program goes and where its request to the proxy ends:
// a CONNECT, of HTTP or of SOCKS. login is where the latter's request begins.
func proxyHead(b []byte) (dest string, head, login, state int) {
	const connect = "CONNECT "
	if len(b) == 0 {
		return "", 0, 0, spyNeedMore
	}
	if b[0] == 0x05 {
		var cmd byte
		if cmd, login, state = socks5ClientCmd(b); state != spyFound {
			return "", 0, 0, state
		}
		if cmd != 0x01 {
			return "", 0, 0, spyNot
		}
	} else if n := min(len(b), len(connect)); !strings.EqualFold(string(b[:n]), connect[:n]) {
		return "", 0, 0, spyNot
	} else if n < len(connect) {
		return "", 0, 0, spyNeedMore
	}
	if dest, head, state = proxyRequest(b); state != spyFound {
		return "", 0, 0, state
	}
	return dest, head, login, state
}

// proxyReply reads a proxy's answers to such a request, from the first: how long
// they are, 0 while they are not whole, and whether the connection is made.
func proxyReply(b []byte) (whole int, ok bool) {
	if len(b) < 2 {
		return 0, false
	}
	if b[0] != 0x05 {
		i := bytes.Index(b, []byte("\r\n\r\n"))
		if i < 0 {
			return 0, false
		}
		f := strings.Fields(string(b[:bytes.IndexByte(b, '\r')]))
		return i + 4, len(f) > 1 && strings.HasPrefix(f[1], "2")
	}
	off := 2
	switch b[1] {
	case 0x00:
	case 0x02:
		if off = 4; len(b) < off {
			return 0, false
		}
		if b[3] != 0x00 {
			return len(b), false
		}
	default:
		return len(b), false
	}
	if len(b) < off+4 {
		return 0, false
	}
	_, n, state := socksAddr(b[off+3:])
	switch {
	case state == spyNeedMore:
		return 0, false
	case state == spyNot:
		return len(b), false
	}
	return off + 3 + n, b[off+1] == 0x00
}

// soleHello tells whether b is one TLS ClientHello and nothing after it, that
// announces nothing either (early data).
func soleHello(b []byte) int {
	if b[0] != 0x16 {
		return spyNot
	}
	h, state := firstHello(b)
	if state != spyFound {
		return state
	}
	if len(b) > 5+len(h) || int(h[1])<<16|int(h[2])<<8|int(h[3]) != len(h)-4 {
		return spyNot
	}
	state = spyFound
	if !helloExtensions(h, func(kind uint16, _ []byte) bool {
		if kind == 42 { // early_data
			state = spyNot
		}
		return state == spyFound
	}) {
		return spyNot
	}
	return state
}
