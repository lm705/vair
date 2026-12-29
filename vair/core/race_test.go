package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// proxyEngine is an engine's HTTP and SOCKS port: it takes every CONNECT and does
// with the rest what then says.
type proxyEngine struct {
	leg   *leg
	pause func() // before it takes a CONNECT
	mu    sync.Mutex
	got   [][]byte // the first thing each program sent after its request
}

func newProxyEngine(t *testing.T, name string, then func(c net.Conn, said []byte)) *proxyEngine {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	e := &proxyEngine{leg: newLeg(name), pause: func() {}}
	e.leg.http = ln.Addr().(*net.TCPAddr).Port
	e.leg.socks = e.leg.http
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				over := make(chan struct{})
				defer close(over)
				defer c.Close()
				go func() { // an engine that is stopped takes its connections with it
					select {
					case <-e.leg.done:
						time.Sleep(10 * time.Millisecond)
						c.Close()
					case <-over:
					}
				}()
				if !e.request(c) {
					return
				}
				b := make([]byte, 16<<10)
				n, err := c.Read(b)
				if err != nil {
					return
				}
				e.mu.Lock()
				e.got = append(e.got, b[:n])
				e.mu.Unlock()
				then(c, b[:n])
			}()
		}
	}()
	return e
}

// request is the proxy's part. A SOCKS client has to log in.
func (e *proxyEngine) request(c net.Conn) bool {
	r := bufio.NewReader(io.LimitReader(c, 1)) // not a byte of what follows
	one := func() byte {
		r.Reset(io.LimitReader(c, 1))
		b, _ := r.ReadByte()
		return b
	}
	skip := func(n int) {
		for range n {
			one()
		}
	}
	if b := one(); b != 5 {
		line := []byte{b}
		for !bytes.HasSuffix(line, []byte("\r\n\r\n")) {
			if line = append(line, one()); len(line) > 1000 {
				return false
			}
		}
		e.pause()
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n") //nolint:errcheck
		return true
	}
	skip(int(one()))
	c.Write([]byte{5, 2}) //nolint:errcheck
	skip(1)
	skip(int(one()))
	skip(int(one()))
	c.Write([]byte{1, 0}) //nolint:errcheck
	skip(3 + 1 + 4 + 2)
	c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 1, 1}) //nolint:errcheck
	return true
}

func (e *proxyEngine) heard() [][]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.got)
}

// What an engine may do with a connection. An answer is longer than a proxy's own.
func answers(name string) func(net.Conn, []byte) {
	return func(c net.Conn, _ []byte) {
		io.WriteString(c, name+strings.Repeat(".", 1000)) //nolint:errcheck
		io.Copy(io.Discard, c)                            //nolint:errcheck
	}
}

func isSilent(c net.Conn, _ []byte) { io.Copy(io.Discard, c) } //nolint:errcheck

// hangsUp takes as long as a server at the very least; refuses is a rule's doing.
func hangsUp(net.Conn, []byte) { time.Sleep(4 * refusalTakes) }
func refuses(net.Conn, []byte) {}

// program is a connection through Vair's forwarder.
type program struct {
	net.Conn
	t *testing.T
	r *bufio.Reader
}

// opens makes a connection to dest with an HTTP CONNECT or a SOCKS login, and
// says first on it.
func opens(t *testing.T, to *legSwitch, label, dest string, first []byte) *program {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, done := context.WithCancel(context.Background())
	t.Cleanup(func() { done(); ln.Close() })
	go serveCounted(ctx, ln, to, label)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	p := &program{Conn: c, t: t, r: bufio.NewReader(c)}
	if label == "proxy-http" {
		io.WriteString(c, "CONNECT "+dest+" HTTP/1.1\r\nHost: "+dest+"\r\n\r\n") //nolint:errcheck
		for line := ""; line != "\r\n"; {
			if line, err = p.r.ReadString('\n'); err != nil {
				t.Fatal(err)
			}
		}
	} else {
		for _, step := range []struct {
			say  string
			back int
		}{{"\x05\x01\x02", 2}, {"\x01\x01u\x01p", 2}, {"\x05\x01\x00\x01\xcb\x00\x71\x05\x01\xbb", 10}} {
			io.WriteString(c, step.say) //nolint:errcheck
			if _, err := io.ReadFull(p.r, make([]byte, step.back)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(first) > 0 {
		c.Write(first) //nolint:errcheck
	}
	return p
}

// answeredBy is the name in the first answer, "" when it is hung up on.
func (p *program) answeredBy() string {
	name, err := p.r.ReadString('.')
	if err != nil && !errors.Is(err, io.EOF) {
		p.t.Errorf("no answer: %v", err)
	}
	return strings.TrimSuffix(name, ".")
}

func (p *program) waitsFor(d time.Duration) bool {
	p.SetReadDeadline(time.Now().Add(d)) //nolint:errcheck
	_, err := p.r.Peek(1)
	p.SetReadDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// helloFor is the ClientHello of a real client; ended with an extension that says
// that data follows at once when early.
func helloFor(t *testing.T, name string, early bool) []byte {
	t.Helper()
	here, there := net.Pipe()
	defer here.Close()
	go tls.Client(there, &tls.Config{ServerName: name}).Handshake() //nolint:errcheck
	b := make([]byte, 16<<10)
	n, err := here.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	b = b[:n]
	if early {
		b = append(b, 0, 42, 0, 0)
		add := func(at, size int) { // the lengths the extension is part of
			n := 4
			for i := size - 1; i >= 0; i-- {
				n += int(b[at+i])
				b[at+i] = byte(n)
				n >>= 8
			}
		}
		add(3, 2)
		add(6, 3)
		p := 5 + 38
		p += 1 + int(b[p])
		p += 2 + int(b[p])<<8 + int(b[p+1])
		p += 1 + int(b[p])
		add(p, 2)
	}
	return b
}

func TestWhatCanBeAskedTwice(t *testing.T) {
	hello := helloFor(t, "example.com", false)
	for _, c := range []struct {
		name string
		b    []byte
		want int
	}{
		{"a ClientHello", hello, spyFound},
		{"a part of one", hello[:len(hello)-1], spyNeedMore},
		{"one with something after it", append(slices.Clone(hello), 0x17), spyNot},
		{"one with early data to come", helloFor(t, "example.com", true), spyNot},
		{"a request", []byte("GET / HTTP/1.1\r\n\r\n"), spyNot},
	} {
		if got := soleHello(c.b); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if name, _ := payloadName(helloFor(t, "example.com", true)); name != "example.com" {
		t.Errorf("the name is read as %q", name)
	}
}

func TestTheProxysOwnAnswer(t *testing.T) {
	for _, c := range []struct {
		b     string
		whole int
		ok    bool
	}{
		{"HTTP/1.1 200 OK\r\n\r\nmore", 19, true},
		{"HTTP/1.1 200 OK\r\n", 0, false},
		{"HTTP/1.1 503 No\r\n\r\n", 19, false},
		{"\x05\x00", 0, false},
		{"\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x01\x01", 12, true},
		{"\x05\x02\x01\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x01\x01more", 14, true},
		{"\x05\x02\x01\x01", 4, false},
		{"\x05\x00\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00", 12, false},
	} {
		if whole, ok := proxyReply([]byte(c.b)); whole != c.whole || ok != c.ok {
			t.Errorf("%q: %d %v, want %d %v", c.b, whole, ok, c.whole, c.ok)
		}
	}
}

// An engine that is stopped, or a rule of its that refuses, in the middle of being
// asked again.
func TestAskingAnEngineThatHangsUp(t *testing.T) {
	http := []byte("CONNECT example.com:443 HTTP/1.1\r\n\r\n")
	socks := append([]byte{5, 1, 2, 1, 1, 'a', 1, 'b'}, 5, 1, 0, 1, 203, 0, 113, 5, 1, 187)
	for name, c := range map[string]struct {
		head  []byte
		login int
		says  []string // one after each thing it is told; then it hangs up
	}{
		"http, at once":        {http, 0, nil},
		"http, refused":        {http, 0, []string{"HTTP/1.1 503 Service Unavailable\r\n\r\n"}},
		"http, half an answer": {http, 0, []string{"HTTP/1.1 200 Conn"}},
		"socks, at once":       {socks, 8, nil},
		"socks, at the login":  {socks, 8, []string{"\x05\x02"}},
		"socks, after it":      {socks, 8, []string{"\x05\x02", "\x01\x00"}},
		"socks, refused":       {socks, 8, []string{"\x05\x02", "\x01\x00", "\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"}},
	} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		over := make(chan struct{})
		go func() {
			defer close(over)
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			b := make([]byte, 1000)
			for _, say := range c.says {
				conn.Read(b)              //nolint:errcheck
				io.WriteString(conn, say) //nolint:errcheck
			}
		}()
		conn, reply, err := askEngine(l.Addr().(*net.TCPAddr).Port, c.head, c.login)
		if err == nil || conn != nil || reply != nil {
			t.Errorf("%s: %v %q %v", name, conn, reply, err)
		}
		l.Close()
		<-over
	}
}

// A connection without an answer is asked of the server that was found, and is
// that server's from then on: its bytes, and its end.
func TestAnUnansweredConnectionIsAskedOfAnother(t *testing.T) {
	hello := helloFor(t, "example.com", false)
	for _, label := range []string{"proxy-http", "proxy-socks", relayLabelTUN} {
		a, b := newProxyEngine(t, "A", isSilent), newProxyEngine(t, "B", answers("B"))
		s := newLegSwitch(a.leg)
		p := opens(t, s, label, "203.0.113.5:443", hello)
		if !p.waitsFor(50 * time.Millisecond) {
			t.Fatalf("%s: answered by nobody", label)
		}
		s.offer(b.leg)
		if got := p.answeredBy(); got != "B" {
			t.Errorf("%s: answered by %q", label, got)
		}
		if got := b.heard(); len(got) != 1 || !bytes.Equal(got[0], hello) {
			t.Errorf("%s: B was asked %d times, or something else", label, len(got))
		}
		if n := a.leg.counter.ServerDown.Load(); n != 0 {
			t.Errorf("%s: %d bytes speak for the silent server", label, n)
		}
		if b.leg.counter.ServerDown.Load() == 0 {
			t.Errorf("%s: B's bytes are not counted as its own", label)
		}
		s.mu.Lock()
		onA, onB := len(a.leg.relays), len(b.leg.relays)
		s.mu.Unlock()
		if onA != 0 || onB != 1 {
			t.Errorf("%s: %d connections on A, %d on B", label, onA, onB)
		}
		// New ones are asked of both at once.
		if got := opens(t, s, label, "203.0.113.5:443", hello).answeredBy(); got != "B" {
			t.Errorf("%s: the next is answered by %q", label, got)
		}
	}
}

func TestTheFirstAnswerCounts(t *testing.T) {
	late := func(c net.Conn, said []byte) { time.Sleep(150 * time.Millisecond); answers("A")(c, said) }
	a, b := newProxyEngine(t, "A", late), newProxyEngine(t, "B", isSilent)
	s := newLegSwitch(a.leg)
	s.offer(b.leg)
	p := opens(t, s, "proxy-http", "example.com:443", helloFor(t, "example.com", false))
	if got := p.answeredBy(); got != "A" || len(b.heard()) != 1 {
		t.Errorf("answered by %q; B asked %d times", got, len(b.heard()))
	}
	if s.withdraw(b.leg) {
		t.Error("B is kept, and has nothing open")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := a.leg.usual; d < 100*time.Millisecond || d > time.Second {
		t.Errorf("A usually takes %s", d)
	}
}

// The first server answers while the engine of the other is still taking the
// request: there is nothing left to put to that one.
func TestAnAnswerWhileTheOtherIsBeingAsked(t *testing.T) {
	hello, asked, go1, go2 := helloFor(t, "example.com", false), make(chan struct{}), make(chan struct{}), make(chan struct{})
	a := newProxyEngine(t, "A", func(c net.Conn, said []byte) { <-go1; answers("A")(c, said) })
	b := newProxyEngine(t, "B", answers("B"))
	b.pause = func() { close(asked); <-go2 }
	s := newLegSwitch(a.leg)
	p := opens(t, s, "proxy-http", "example.com:443", hello)
	waitUntil(t, "A is asked", time.Second, func() bool { return len(a.heard()) == 1 })
	s.offer(b.leg)
	<-asked
	close(go1)
	if got := p.answeredBy(); got != "A" {
		t.Errorf("answered by %q", got)
	}
	close(go2)
	time.Sleep(50 * time.Millisecond) // a fault here ends the whole program
	if n := len(b.heard()); n != 0 {
		t.Errorf("B was asked %d times all the same", n)
	}
}

// Whatever comes first, and whenever another server is offered, withdrawn or takes
// over: a program hears one server from its first byte on, or has its end.
func TestInWhateverOrderThingsHappen(t *testing.T) {
	withFakeEngines(t)
	hello := helloFor(t, "example.com", false)
	some := func(ms int) { time.Sleep(time.Duration(rand.IntN(ms*1000)) * time.Microsecond) }
	engine := func(name string, first int) *proxyEngine {
		e := newProxyEngine(t, name, func(c net.Conn, said []byte) {
			if !bytes.Equal(said, hello) {
				t.Errorf("%s hears %d bytes of %d", name, len(said), len(hello))
			}
			some(5)
			switch first + rand.IntN(5-first) {
			case 0:
				isSilent(c, said)
			case 1:
			default:
				io.WriteString(c, name+strings.Repeat(".", 1000)) //nolint:errcheck
				io.Copy(c, c)                                     //nolint:errcheck
			}
		})
		e.pause = func() { some(4) }
		return e
	}
	var all sync.WaitGroup
	for n := range 30 {
		// Of the two one is not silent: the one that is there in the end.
		silent, stays := n%5 != 3, n%5 == 3
		a, b := engine("A", btoi(!silent)), engine("B", btoi(!stays))
		s := newLegSwitch(a.leg)
		s.mayRace(true, "")
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, done := context.WithCancel(context.Background())
		t.Cleanup(func() { done(); ln.Close() })
		go serveCounted(ctx, ln, s, "proxy-http")
		over := make(chan struct{})
		for range 8 {
			all.Go(func() {
				some(8)
				c, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				go func() { <-over; c.SetDeadline(time.Now().Add(3 * time.Second)) }() //nolint:errcheck
				io.WriteString(c, "CONNECT example.com:443 HTTP/1.1\r\n\r\n")          //nolint:errcheck
				r := bufio.NewReader(c)
				for line := ""; line != "\r\n"; {
					if line, err = r.ReadString('\n'); err != nil {
						return
					}
				}
				some(2)
				c.Write(hello) //nolint:errcheck
				got := make([]byte, 1001)
				if have, err := io.ReadFull(r, got); have > 0 && (err != nil || strings.Trim(string(got[1:]), ".") != "") {
					t.Errorf("a program hears %d bytes: %.20q, %v", have, got, err)
				} else if have == 0 {
					if errors.Is(err, os.ErrDeadlineExceeded) && n%5 >= 2 {
						t.Errorf("round %d: a program has neither an answer nor an end", n)
					}
					return
				}
				io.WriteString(c, "more") //nolint:errcheck
				if have, _ := io.ReadFull(r, got[:4]); string(got[:have]) != "more"[:have] {
					t.Errorf("and then %q", got[:have])
				}
			})
		}
		all.Go(func() {
			defer close(over)
			some(8)
			if n%5 < 3 {
				s.offer(b.leg)
			} else {
				s.ahead(b.leg)
			}
			switch some(8); n % 5 {
			case 0:
				(&besideLeg{legs: s, leg: b.leg}).drop()
			case 1:
				s.cleared(time.Now(), true)
			case 3:
				s.back(b.leg, false)
				some(8)
				s.giveUp(b.leg)
				some(8)
				s.dropOld("over")
				for range 10 {
					some(20)
					s.cleared(time.Now(), false)
				}
			default:
				if n%2 == 0 {
					s.back(b.leg, false)
					some(8)
				}
				s.follow(b.leg)
				s.abandon(a.leg, time.Now())
				for range 10 { // an end is held until B has answered a check
					some(20)
					s.cleared(time.Now(), false)
				}
			}
		})
	}
	all.Wait()
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// A server picked by hand has the new connections at once, all but the ones that
// cannot be asked twice, and the one in use keeps its own until the other has
// answered.
func TestAServerIsGoneToBeforeItHasAnswered(t *testing.T) {
	withFakeEngines(t)
	hello := helloFor(t, "example.com", false)
	a := newProxyEngine(t, "A", answers("A"))
	b := newProxyEngine(t, "B", func(c net.Conn, said []byte) { time.Sleep(50 * time.Millisecond); answers("B")(c, said) })
	s := newLegSwitch(a.leg)
	s.mayRace(true, "https://check.example.com/")
	open := opens(t, s, "proxy-http", "example.com:443", hello)
	open.answeredBy()
	s.ahead(b.leg)
	for name, c := range map[string]struct {
		first []byte
		want  string
	}{
		"a ClientHello": {hello, "B"},
		"a request":     {[]byte("POST /pay HTTP/1.1\r\nHost: example.com\r\n\r\n"), "A"},
		"early data":    {helloFor(t, "example.com", true), "A"},
		"our check":     {helloFor(t, "check.example.com", false), "A"},
	} {
		if got := opens(t, s, "proxy-http", "203.0.113.5:443", c.first).answeredBy(); got != c.want {
			t.Errorf("%s: answered by %q, want %q", name, got, c.want)
		}
	}
	if n := len(b.heard()); n != 1 {
		t.Errorf("B was asked %d times", n)
	}
	if s.suspect(time.Now().Add(time.Minute)) {
		t.Error("a server that has not answered yet is suspected of being gone")
	}
	if left := s.follow(b.leg); left != a.leg || s.present() != b.leg || s.before != nil || oldLegs(s) != 1 {
		t.Errorf("B is not the present server with A before it")
	}
	s.dropOld("another has been chosen")
	if _, err := io.Copy(io.Discard, open.r); err != nil {
		t.Errorf("the open one has no end: %v", err)
	}
	if a := s.advise(s.begin(nopConn{})); a.unproven || a.once != nil {
		t.Error("B counts as one that has not answered")
	}
}

// One that says nothing costs the connections opened meanwhile the time until back,
// and no more; one that hangs up on them, nothing.
func TestAServerGoneToThatDoesNotAnswer(t *testing.T) {
	withFakeEngines(t)
	hello := helloFor(t, "example.com", false)
	for _, label := range []string{"proxy-http", "proxy-socks", relayLabelTUN} {
		a, b := newProxyEngine(t, "A", answers("A")), newProxyEngine(t, "B", isSilent)
		s := newLegSwitch(a.leg)
		s.ahead(b.leg)
		waits := opens(t, s, label, "203.0.113.5:443", hello)
		part := opens(t, s, label, "203.0.113.5:443", hello[:20])
		fresh := opens(t, s, label, "203.0.113.5:443", nil)
		if !waits.waitsFor(50 * time.Millisecond) {
			t.Fatalf("%s: answered by nobody", label)
		}
		s.back(b.leg, false)
		if s.present() != a.leg {
			t.Fatalf("%s: A is not the present server again", label)
		}
		part.Write(hello[20:]) //nolint:errcheck
		fresh.Write(hello)     //nolint:errcheck
		for name, p := range map[string]*program{"waits": waits, "part": part, "fresh": fresh, "new": opens(t, s, label, "203.0.113.5:443", hello)} {
			if got := p.answeredBy(); got != "A" {
				t.Errorf("%s: %s is answered by %q", label, name, got)
			}
		}
		if s.giveUp(b.leg); oldLegs(s) != 0 {
			t.Errorf("%s: B is kept, and has nothing open", label)
		}
	}

	a, b := newProxyEngine(t, "A", answers("A")), newProxyEngine(t, "B", hangsUp)
	s := newLegSwitch(a.leg)
	s.ahead(b.leg)
	began := time.Now()
	if got := opens(t, s, "proxy-http", "example.com:443", hello).answeredBy(); got != "A" || time.Since(began) > 500*time.Millisecond {
		t.Errorf("hung up on by B: answered by %q after %s", got, time.Since(began))
	}
	if s.present() != b.leg {
		t.Error("one connection is no verdict on B")
	}
}

// One that has answered and is not wanted any more, because the user has asked for
// something else meanwhile, is not left as the present server.
func TestAServerGoneToThatIsNotWantedAnyMore(t *testing.T) {
	withFakeEngines(t)
	hello := helloFor(t, "example.com", false)
	for _, open := range []bool{false, true} {
		a, b, c := newProxyEngine(t, "A", answers("A")), newProxyEngine(t, "B", answers("B")), newProxyEngine(t, "C", answers("C"))
		s := newLegSwitch(a.leg)
		s.ahead(b.leg)
		if open {
			if got := opens(t, s, "proxy-http", "example.com:443", hello).answeredBy(); got != "B" {
				t.Fatalf("answered by %q", got)
			}
		}
		(&besideLeg{legs: s, leg: b.leg}).drop()
		if s.present() != a.leg || s.before != nil || oldLegs(s) != btoi(open) {
			t.Fatalf("A is not the present server again, with %d before it", oldLegs(s))
		}
		if got := opens(t, s, "proxy-http", "example.com:443", hello).answeredBy(); got != "A" {
			t.Errorf("a new connection is answered by %q", got)
		}
		if left := s.follow(c.leg); left != a.leg {
			t.Errorf("C has taken over from %s", left.name)
		}
	}
}

// What has had its answer from a server that is given up is not cut: in proxy mode a
// site that goes around the VPN passes the same engine.
func TestWhatAServerGivenUpHasAnswered(t *testing.T) {
	withFakeEngines(t)
	prev := legLook
	legLook = 10 * time.Millisecond
	t.Cleanup(func() { legLook = prev })
	a, b := newProxyEngine(t, "A", isSilent), newProxyEngine(t, "B", answers("B"))
	s := newLegSwitch(a.leg)
	s.ahead(b.leg)
	p := opens(t, s, "proxy-http", "example.com:443", helloFor(t, "example.com", false))
	if got := p.answeredBy(); got != "B" {
		t.Fatalf("answered by %q", got)
	}
	s.giveUp(b.leg)
	io.CopyN(io.Discard, p.r, 999) //nolint:errcheck // the rest of the answer
	if s.present() != a.leg || oldLegs(s) != 1 || !p.waitsFor(50*time.Millisecond) {
		t.Error("the connection has not been kept")
	}
	p.Close()
	waitUntil(t, "B is gone", time.Second, func() bool { return oldLegs(s) == 0 })
}

// What could count twice goes to one server only: to the one that answers, when
// nothing of it has been sent.
func TestWhatIsNotAskedTwice(t *testing.T) {
	for name, first := range map[string][]byte{
		"a request":  []byte("POST /pay HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		"early data": helloFor(t, "example.com", true),
	} {
		a, b := newProxyEngine(t, "A", isSilent), newProxyEngine(t, "B", answers("B"))
		s := newLegSwitch(a.leg)
		p := opens(t, s, "proxy-http", "example.com:443", first)
		waitUntil(t, "A is asked", time.Second, func() bool { return len(a.heard()) == 1 })
		s.offer(b.leg)
		if !p.waitsFor(100*time.Millisecond) || len(b.heard()) != 0 {
			t.Errorf("%s, sent already: B was asked %d times", name, len(b.heard()))
		}
		if got := opens(t, s, "proxy-http", "example.com:443", first).answeredBy(); got != "B" || len(a.heard()) != 1 {
			t.Errorf("%s, not sent yet: answered by %q; A was asked %d times", name, got, len(a.heard()))
		}
	}
}

// The request of a program that uses no CONNECT goes to the server that answers,
// unless the silent one has had it. Our own check in proxy mode is such a request.
func TestAPlainProxyRequestGoesToTheServerThatAnswers(t *testing.T) {
	engine := func(name string, silent bool) (*leg, *atomic.Int64) {
		var asked atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked.Add(1)
			if silent {
				<-r.Context().Done()
				return
			}
			io.WriteString(w, name+strings.Repeat(".", 1000)) //nolint:errcheck
		}))
		t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
		l := newLeg(name)
		l.http, l.socks = srv.Listener.Addr().(*net.TCPAddr).Port, 1
		return l, &asked
	}
	a, onA := engine("A", true)
	b, onB := engine("B", false)
	s := newLegSwitch(a)
	s.mayRace(true, "http://check.example.com/204")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, done := context.WithCancel(context.Background())
	defer func() { done(); ln.Close() }()
	go serveCounted(ctx, ln, s, "proxy-http")
	proxy := &url.URL{Scheme: "http", Host: ln.Addr().String()}
	get := func(host string) string {
		c := http.Client{Timeout: 300 * time.Millisecond, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
		r, err := c.Get("http://" + host + "/")
		if err != nil {
			return ""
		}
		defer r.Body.Close()
		name := make([]byte, 1)
		io.ReadFull(r.Body, name) //nolint:errcheck
		return string(name)
	}
	if got := get("example.com"); got != "" || onA.Load() != 1 {
		t.Fatalf("answered by %q; A was asked %d times", got, onA.Load())
	}
	s.offer(b)
	if got := get("example.com"); got != "B" || onA.Load() != 1 || onB.Load() != 1 {
		t.Errorf("answered by %q; A was asked %d times, B %d", got, onA.Load(), onB.Load())
	}
	if got := get("check.example.com"); got != "" || onB.Load() != 1 {
		t.Errorf("our own check is answered by %q", got)
	}
}

// Another's answer to our own check would say that the silent server is well.
func TestOurOwnCheckIsNotAskedOfAnother(t *testing.T) {
	for _, c := range []struct {
		label, dest string
		first       []byte
	}{
		{"proxy-http", "check.example.com:443", helloFor(t, "check.example.com", false)},
		{relayLabelTUN, "203.0.113.5:443", helloFor(t, "check.example.com", false)},
		{relayLabelTUN, "203.0.113.5:80", []byte("GET /204 HTTP/1.1\r\nHost: check.example.com\r\n\r\n")},
	} {
		a, b := newProxyEngine(t, "A", isSilent), newProxyEngine(t, "B", answers("B"))
		s := newLegSwitch(a.leg)
		s.mayRace(true, "https://check.example.com/204")
		s.offer(b.leg)
		p := opens(t, s, c.label, c.dest, c.first)
		if !p.waitsFor(engineTakes+100*time.Millisecond) || len(b.heard()) != 0 {
			t.Errorf("%s %s: B was asked", c.label, c.dest)
		}
	}
}

// A connection that is hung up on is held for as long as it takes to know whose
// doing that was.
func TestAConnectionThatIsHungUpOn(t *testing.T) {
	hello := helloFor(t, "example.com", false)
	engines := func() (*legSwitch, *leg) {
		s := newLegSwitch(newProxyEngine(t, "A", hangsUp).leg)
		return s, newProxyEngine(t, "B", answers("B")).leg
	}
	s, b := engines()
	s.mayRace(true, "")
	p := opens(t, s, "proxy-http", "example.com:443", hello)
	if !p.waitsFor(100 * time.Millisecond) {
		t.Error("it has its end before anybody was asked")
	}
	if !s.suspect(time.Now()) {
		t.Error("and nobody is to be asked")
	}
	s.offer(b)
	if got := p.answeredBy(); got != "B" {
		t.Errorf("answered by %q", got)
	}

	// The server answers: it was the site.
	s, _ = engines()
	s.mayRace(true, "")
	p = opens(t, s, "proxy-http", "example.com:443", hello)
	if !p.waitsFor(50 * time.Millisecond) {
		t.Error("it has its end too soon")
	}
	s.cleared(time.Now(), true)
	if p.waitsFor(500 * time.Millisecond) {
		t.Error("the server has answered, and the connection has no end")
	}
	// And the next one is not held: the question has just been asked.
	if p = opens(t, s, "proxy-http", "example.com:443", hello); p.waitsFor(300 * time.Millisecond) {
		t.Error("the next is held too")
	}
	// Nor is one that the rules refuse, and nobody is asked.
	s = newLegSwitch(newProxyEngine(t, "A", refuses).leg)
	s.mayRace(true, "")
	if p = opens(t, s, "proxy-http", "example.com:443", hello); p.waitsFor(300*time.Millisecond) || s.suspect(time.Now()) {
		t.Error("a blocked site is held against the server")
	}
	// Nor is any when there is no other server to go to.
	s, _ = engines()
	if p = opens(t, s, "proxy-http", "example.com:443", hello); p.waitsFor(300 * time.Millisecond) {
		t.Error("it is held for nobody")
	}
}

// With a change of server a connection that has had no answer goes over, and
// another has its end.
func TestWhatGoesOverWithAChange(t *testing.T) {
	withFakeEngines(t)
	hello := helloFor(t, "example.com", false)
	a := newProxyEngine(t, "A", func(c net.Conn, said []byte) {
		if name, _ := payloadName(said); name == "open.example.com" {
			answers("A")(c, said)
		}
		isSilent(c, said)
	})
	b := newProxyEngine(t, "B", answers("B"))
	s := newLegSwitch(a.leg)
	open := opens(t, s, "proxy-http", "open.example.com:443", helloFor(t, "open.example.com", false))
	if got := open.answeredBy(); got != "A" {
		t.Fatalf("answered by %q", got)
	}
	waits := opens(t, s, "proxy-http", "example.com:443", hello)
	fresh := opens(t, s, "proxy-http", "example.com:443", nil) // has said nothing yet
	waitUntil(t, "A is asked", time.Second, func() bool { return len(a.heard()) == 2 })
	s.follow(b.leg)
	s.abandon(a.leg, time.Now())
	if got := waits.answeredBy(); got != "B" {
		t.Errorf("the one that waited: %q", got)
	}
	fresh.Write([]byte("GET / HTTP/1.1\r\n\r\n")) //nolint:errcheck
	if got := fresh.answeredBy(); got != "B" {
		t.Errorf("the one that had said nothing: %q", got)
	}
	if _, err := io.Copy(io.Discard, open.r); err != nil {
		t.Errorf("the open one has no end: %v", err)
	}
	waitUntil(t, "A is gone", time.Second, func() bool { return oldLegs(s) == 0 })
}

// lateEnd is an engine's connection that ends when it is told to.
type lateEnd struct {
	nopConn
	over chan struct{}
}

func (c lateEnd) Read([]byte) (int, error) { <-c.over; return 0, io.EOF }

// Another server takes a connection in the moment in which the first one ends it:
// that end is not the program's.
func TestAnEndThatComesTooLate(t *testing.T) {
	a, b := newLeg("A"), newLeg("B")
	s := newLegSwitch(a)
	r := s.begin(nopConn{})
	engine := lateEnd{over: make(chan struct{})}
	o := newOpening(engine, s, r, func(*leg) int { return 0 })
	o.head, o.again, o.replied, o.spoke = 1, true, true, time.Now()
	here, there := net.Pipe()
	defer there.Close()
	go there.Write([]byte("B")) //nolint:errcheck

	s.mu.Lock() // so that Read stops between its two questions
	got := make(chan string)
	go func() {
		p := make([]byte, 10)
		n, _ := o.Read(p)
		got <- string(p[:n])
	}()
	close(engine.over)
	time.Sleep(20 * time.Millisecond)
	o.mu.Lock()
	o.settle()
	o.mu.Unlock()
	s.now = b
	s.put(r, b)
	s.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	conn := here
	o.has.Store(&conn)
	close(o.decided)
	if g := <-got; g != "B" {
		t.Errorf("the program gets %q", g)
	}
}

// A server that was found for nothing is kept for the connections it has answered,
// and stopped with the last.
func TestAnOfferThatIsWithdrawn(t *testing.T) {
	withFakeEngines(t)
	prev := legLook
	legLook = 10 * time.Millisecond
	t.Cleanup(func() { legLook = prev })
	a, b := newProxyEngine(t, "A", isSilent), newProxyEngine(t, "B", answers("B"))
	s := newLegSwitch(a.leg)
	s.offer(b.leg)
	p := opens(t, s, "proxy-http", "example.com:443", helloFor(t, "example.com", false))
	if got := p.answeredBy(); got != "B" {
		t.Fatalf("answered by %q", got)
	}
	(&besideLeg{legs: s, leg: b.leg}).drop()
	if s.now != a.leg || oldLegs(s) != 1 {
		t.Fatal("B is not kept as an earlier server")
	}
	if a := s.advise(s.begin(nopConn{})); a.next != nil {
		t.Error("it is still offered")
	}
	p.Close()
	waitUntil(t, "B is gone", time.Second, func() bool { return oldLegs(s) == 0 })
}

func TestWhatIsASignThatAServerHasGone(t *testing.T) {
	now := time.Now()
	stand := func(tunnel bool) (*legSwitch, func(ago time.Duration)) {
		l := newLeg("server")
		s := newLegSwitch(l)
		if tunnel {
			s.tunnel = &tunnelShape{}
		}
		s.mayRace(true, "")
		return s, func(ago time.Duration) { // a ClientHello without an answer
			o := newOpening(nopConn{}, s, s.begin(nopConn{}), func(*leg) int { return 0 })
			o.again, o.asked = true, now.Add(-ago)
		}
	}
	s, waits := stand(true)
	waits(500 * time.Millisecond)
	if s.suspect(now) {
		t.Error("half a second is no sign")
	}
	waits(700 * time.Millisecond)
	if !s.suspect(now) {
		t.Error("0.7 s without an answer")
	}
	s.now.usual = 400 * time.Millisecond
	if s.suspect(now) {
		t.Error("this server usually takes 0.4 s")
	}
	s.now.usual = 0
	s.now.answered = now
	if s.suspect(now) {
		t.Error("the server has answered a later one: it is that site")
	}
	s.tunnel = nil
	if !s.suspect(now) {
		t.Error("behind the proxy that can have been a site that goes around the VPN")
	}
	s.mayRace(false, "")
	if s.suspect(now) {
		t.Error("there is no other server to go to")
	}

	// After a question that was answered the next comes later each time.
	s, waits = stand(false)
	for _, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second, 10 * time.Second} {
		s.cleared(now.Add(-time.Hour), true) // so that what waits is a new sign each time
		waits(3 * time.Second)
		rest := time.Until(s.race.calm).Round(100 * time.Millisecond)
		if rest != want || s.suspect(time.Now()) || !s.suspect(time.Now().Add(rest+time.Second)) {
			t.Errorf("asked again after %s, want %s", rest, want)
		}
	}
	s.race.calm = now.Add(-2 * calmOver)
	if s.cleared(now, true); time.Until(s.race.calm) > calmLeast {
		t.Error("and after a quiet time from the beginning")
	}

	// An open connection that waits for its site is one sign, and no more.
	s, _ = stand(false)
	r := s.begin(nopConn{})
	r.up.Add(300)
	s.suspect(now)
	if later := now.Add(patienceOpen); !s.suspect(later) {
		t.Error("a request on an open connection has waited for a second")
	}
	s.cleared(now.Add(time.Second), false)
	r.up.Add(300)
	s.suspect(now.Add(2 * time.Second))
	if s.suspect(now.Add(10 * time.Second)) {
		t.Error("the server has answered us while it waited")
	}
	r.back.Add(600)
	s.suspect(now.Add(11 * time.Second))
	r.up.Add(300)
	s.suspect(now.Add(12 * time.Second))
	if !s.suspect(now.Add(14 * time.Second)) {
		t.Error("it has had its answer since, and waits again")
	}
}

// Nothing on a download waits for an answer, and yet its stop is a sign.
func TestADownloadThatStopsIsASign(t *testing.T) {
	l := newLeg("server")
	s := newLegSwitch(l)
	s.mayRace(true, "")
	now := time.Now()
	flow := func(from, to time.Duration) { // ago
		l.flowing.Store(int64(now.Add(-from).Sub(programStart)))
		l.heard.Store(int64(now.Add(-to).Sub(programStart)))
	}
	s.race.told = now.Add(-time.Minute)
	for _, c := range []struct {
		name     string
		from, to time.Duration
		want     bool
	}{
		{"it goes on", 10 * time.Second, 100 * time.Millisecond, false},
		{"it has stopped", 10 * time.Second, 700 * time.Millisecond, true},
		{"an answer of a second, and then nothing", 5 * time.Second, 4 * time.Second, false},
	} {
		if flow(c.from, c.to); s.suspect(now) != c.want {
			t.Errorf("%s: %v", c.name, !c.want)
		}
	}
	flow(10*time.Second, 700*time.Millisecond)
	if s.cleared(now.Add(-100*time.Millisecond), true); s.suspect(now.Add(time.Hour)) {
		t.Error("the server has answered since: the download was over")
	}

	// What makes a flow: one that pauses begins again.
	r := s.begin(nopConn{})
	r.came(100, l.counter)
	first := l.flowing.Load()
	time.Sleep(20 * time.Millisecond)
	r.came(100, l.counter)
	if l.flowing.Load() != first {
		t.Error("20 ms are a pause")
	}
	l.heard.Add(-int64(2 * flowPause))
	r.came(100, l.counter)
	if l.flowing.Load() == first {
		t.Error("a second is none")
	}
}
