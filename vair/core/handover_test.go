package core

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
	"vair/helper/api"

	"vair/internal/enginecfg"
	"vair/internal/link"
	"vair/internal/netprobe"
)

// throughProxy asks the session's own HTTP port, as a program does.
func throughProxy(t *testing.T, path string) *http.Response {
	t.Helper()
	proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(state.conn.snap().HTTPPort))
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	resp, err := (&http.Client{Transport: tr}).Get("http://site.invalid" + path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func serverNow(t *testing.T) string {
	t.Helper()
	b, _ := io.ReadAll(throughProxy(t, "/who").Body)
	return string(b)
}

// stream is a connection that stays open: read reports the server the next piece
// came through, "" when the connection is over.
func stream(t *testing.T) (read func() string, resp *http.Response) {
	t.Helper()
	return streamOf(t, "/stream")
}

func streamOf(t *testing.T, path string) (read func() string, resp *http.Response) {
	t.Helper()
	resp = throughProxy(t, path)
	r := bufio.NewReader(resp.Body)
	return func() string {
		s, err := r.ReadString('\n')
		if err != nil {
			return ""
		}
		return strings.TrimSpace(s)
	}, resp
}

// lines reads n pieces and returns the last.
func lines(read func() string, n int) (last string) {
	for range n {
		if last = read(); last == "" {
			return ""
		}
	}
	return last
}

func smooth(t *testing.T, row int) *connPlan {
	p := plan(t, ModeProxy, row)
	p.inPlace, p.keepOpen, p.stay = true, true, true
	return p
}

// picked is a server chosen by hand, with nothing to be kept.
func picked(t *testing.T, row int) *connPlan {
	p := plan(t, ModeProxy, row)
	p.inPlace = true
	return p
}

func waitUntil(t *testing.T, what string, within time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(within); !ok(); {
		if time.Now().After(end) {
			t.Fatalf("not after %s: %s", within, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func oldLegs(s *legSwitch) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.old)
}

func TestOpenConnectionsOutliveAChangeOfServer(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "first"), fakeLink(fakeSecond, "second"))
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	before := state.conn.snap()
	first := state.conn.legs.now
	read, resp := stream(t)
	if got := read(); got != fakeWorks {
		t.Fatalf("the stream begins on %q", got)
	}

	if !connectNow(smooth(t, 1)) {
		t.Fatalf("not moved: %+v", state.conn.snap())
	}
	cs := state.conn.snap()
	if cs.EntryName != "second" || cs.Session == before.Session || cs.HTTPPort != before.HTTPPort || cs.Checking || cs.Next != "" {
		t.Errorf("state = %+v", cs)
	}
	if got := serverNow(t); got != fakeSecond {
		t.Errorf("a new connection goes to %q", got)
	}
	// Far more than what could have been on the way before the change.
	if got := lines(read, 60); got != fakeWorks {
		t.Errorf("the open connection ended or moved: %q", got)
	}
	if u := ownProxyURL(cs); u == nil || u.Port() != strconv.Itoa(cs.SrcFetchPort) || cs.SrcFetchPort == before.SrcFetchPort {
		t.Errorf("Vair's own requests go to %v, want the new engine", u)
	}

	// With its last connection the first server goes.
	resp.Body.Close()
	waitUntil(t, "the first engine is stopped", 5*time.Second, func() bool {
		select {
		case <-first.engines[0].gone:
			return oldLegs(state.conn.legs) == 0
		default:
			return false
		}
	})
	if got := serverNow(t); got != fakeSecond {
		t.Errorf("afterwards: %q", got)
	}
}

func TestAServerThatDoesNotAnswerLeavesTheConnectionUp(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "works"), fakeLink(fakeSilent, "silent"), fakeLink(fakeRefuses, "refuses"))
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	before := state.conn.snap()
	read, _ := stream(t)
	for row, want := range map[int]string{1: errNoAnswer.Error(), 2: "line 40"} {
		p := smooth(t, row)
		if connectNow(p) {
			t.Fatalf("%s: connected", p.name)
		}
		if p.kept == nil || !strings.Contains(p.kept.Error(), want) {
			t.Errorf("%s: %v, want %q", p.name, p.kept, want)
		}
		cs := state.conn.snap()
		if cs.Session != before.Session || cs.Status != ConnConnected || cs.Next != "" {
			t.Errorf("%s: state = %+v", p.name, cs)
		}
		if got := lines(read, 60); got != fakeWorks {
			t.Errorf("%s: the open connection ended: %q", p.name, got)
		}
		if got := serverNow(t); got != fakeWorks {
			t.Errorf("%s: a new connection goes to %q", p.name, got)
		}
	}
}

// told collects the notifications for a user who is not looking at the window.
func told(t *testing.T) <-chan string {
	said := make(chan string, 8)
	prev := notifyUnseen
	notifyUnseen = func(text string) { said <- text }
	t.Cleanup(func() { notifyUnseen = prev })
	return said
}

func TestTheUserIsToldOfAServerThatDidNotTakeOver(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "works"), fakeLink(fakeRefuses, "refuses"), fakeLink(fakeSecond, "second"))
	withAutoSettings(t, func(s *AppSettings) { s.KeepConnections = true })
	said := told(t)
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	plan(t, ModeProxy, 1).connectByUser()
	select {
	case got := <-said:
		if got != notifyKept("refuses", false) {
			t.Errorf("%q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing is said")
	}
	plan(t, ModeProxy, 2).connectByUser()
	waitUntil(t, "the second is connected", 10*time.Second, func() bool { return state.conn.snap().EntryName == "second" })
	if len(said) != 0 {
		t.Errorf("of one that has: %q", <-said)
	}

	// Without anything to keep, the VPN is off now.
	withAutoSettings(t, func(s *AppSettings) { s.KeepConnections = false })
	plan(t, ModeProxy, 1).connectByUser()
	select {
	case got := <-said:
		if got != notifyNotConnected("refuses", false) || state.conn.snap().Status != ConnError {
			t.Errorf("%q, %s", got, state.conn.snap().Status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing is said of the end of the connection")
	}
	plan(t, ModeProxy, 1).connectByUser()
	Disconnect() // given up, which is no news
	waitForStatus(t, ConnIdle, 4*time.Second)
	if len(said) != 0 {
		t.Errorf("of one that was given up: %q", <-said)
	}

	texts := map[string]bool{}
	for _, lang := range []string{"en", "ru"} {
		withAutoSettings(t, func(s *AppSettings) { s.Language = lang })
		for _, text := range []string{notifyKept("a", true), notifyKept("a", false), notifyNotSwitched(true), notifyNotSwitched(false),
			notifyNotConnected("a", true), notifyNotConnected("a", false)} {
			texts[text] = true
		}
	}
	if len(texts) != 12 {
		t.Errorf("%d different texts, want 12", len(texts))
	}
}

func TestWithoutKeepingThemOpenConnectionsEnd(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "first"), fakeLink(fakeSecond, "second"))
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	before, legs := state.conn.snap(), state.conn.legs
	first := legs.now.engines[0]
	read, _ := stream(t)
	read()
	markNoAnswer(state.conn, before.Session, true) // nor does it matter that it was dead
	if !connectNow(picked(t, 1)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	cs := state.conn.snap()
	if cs.EntryName != "second" || cs.NoAnswer || cs.HTTPPort != before.HTTPPort || state.conn.legs != legs {
		t.Errorf("not in the same connection: %+v", cs)
	}
	if got := lines(read, 100000); got != "" {
		t.Errorf("the open connection goes on through %q", got)
	}
	waitUntil(t, "the first engine is stopped", 3*time.Second, func() bool {
		select {
		case <-first.gone:
			return oldLegs(legs) == 0
		default:
			return false
		}
	})
	if got := serverNow(t); got != fakeSecond {
		t.Errorf("a new connection goes to %q", got)
	}
}

// One picked by hand that does not answer is gone to all the same, and the
// connection bar says what is wrong with it.
func TestAPickedServerThatDoesNotAnswer(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "works"), fakeLink(fakeRefuses, "refuses"), fakeLink(fakeSilent, "silent"))
	for row, want := range map[int]string{1: "of the reason", 2: "no traffic"} {
		if !connectNow(plan(t, ModeProxy, 0)) {
			t.Fatal(state.conn.snap().ErrMsg)
		}
		p := picked(t, row)
		if connectNow(p) || p.kept != nil {
			t.Fatalf("row %d: connected, or the one before is kept: %v", row, p.kept)
		}
		if cs := state.conn.snap(); cs.Status != ConnError || !strings.Contains(cs.ErrMsg, want) {
			t.Errorf("row %d: %q, %q", row, cs.Status, cs.ErrMsg)
		}
	}
}

// AUTO's "Switch now" goes on to the next one instead, and with nobody answering
// the connection stays, also when the server there is silent: the tunnel and the
// block are worth keeping.
func TestSwitchNowLeavesASilentConnectionUp(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "first"), fakeLink(fakeSilent, "silent"), fakeLink(fakeSecond, "second"))
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	before, legs := state.conn.snap(), state.conn.legs
	read, _ := stream(t)
	read()
	markNoAnswer(state.conn, before.Session, true)
	for _, keep := range []bool{false, true} {
		p := picked(t, 1)
		p.stay, p.keepOpen = true, keep
		if connectNow(p) || p.kept == nil {
			t.Fatalf("kept %v: %+v", p.kept, state.conn.snap())
		}
		if cs := state.conn.snap(); cs.Session != before.Session || !cs.NoAnswer || state.conn.legs != legs {
			t.Errorf("not the same connection: %+v", cs)
		}
	}
	// The next one answers. What is open on a silent server is not kept.
	p := picked(t, 2)
	p.stay, p.keepOpen = true, true
	if !connectNow(p) {
		t.Fatal(p.kept)
	}
	if cs := state.conn.snap(); cs.EntryName != "second" || cs.NoAnswer || state.conn.legs != legs {
		t.Errorf("not in the same connection: %+v", cs)
	}
	if got := lines(read, 100000); got != "" {
		t.Errorf("the open connection goes on through %q", got)
	}
}

// A name that cannot be asked for through a silent tunnel says nothing about the
// server: one picked by hand gets a connection of its own.
func TestANameBehindASilentTunnel(t *testing.T) {
	timeout := fmt.Errorf("%w: %w", errLookup, context.DeadlineExceeded)
	silent := ConnState{Mode: ModeTUN, NoAnswer: true}
	for _, c := range []struct {
		what string
		cs   ConnState
		kept error
		want bool
	}{
		{"no answer to the lookup", silent, timeout, true},
		{"no such name", silent, fmt.Errorf("%w: %w", errLookup, netprobe.ErrNoSuchHost), false},
		{"the server does not answer", silent, errNoAnswer, false},
		{"connected", silent, nil, false},
		{"the server in use answers", ConnState{Mode: ModeTUN}, timeout, false},
		{"no tunnel", ConnState{Mode: ModeProxy, NoAnswer: true}, timeout, false},
	} {
		if got := (&connPlan{kept: c.kept}).unasked(c.cs); got != c.want {
			t.Errorf("%s: %v", c.what, got)
		}
	}
}

func TestADisconnectEndsEarlierServersToo(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "a"), fakeLink(fakeSecond, "b"), fakeLink(fakeThird, "c"), fakeLink("192.0.2.17", "d"))
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	legs := state.conn.legs
	var reads []func() string
	var engines []*engineProc
	for row := range 4 {
		if row > 0 && !connectNow(smooth(t, row)) {
			t.Fatalf("row %d: %+v", row, state.conn.snap())
		}
		read, _ := stream(t)
		read()
		reads = append(reads, read)
		engines = append(engines, legs.now.engines...)
	}
	// Two earlier ones are kept, and the first is over.
	if n := oldLegs(legs); n != maxOldLegs {
		t.Errorf("%d earlier servers", n)
	}
	if got := lines(reads[0], 100000); got != "" {
		t.Errorf("the first connection goes on through %q", got)
	}
	if got := lines(reads[1], 60); got != fakeSecond {
		t.Errorf("the second: %q", got)
	}
	Disconnect()
	waitForStatus(t, ConnIdle, 4*time.Second)
	for i, e := range engines {
		select {
		case <-e.gone:
		case <-time.After(3 * time.Second):
			t.Errorf("engine %d is left running", i)
		}
	}
	for i, read := range reads[1:] {
		if got := lines(read, 100000); got != "" {
			t.Errorf("connection %d goes on through %q", i+1, got)
		}
	}
}

func TestADisconnectWhileAnotherServerIsTried(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "works"), fakeLink(fakeHangs, "hangs"))
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	settingsMu.Lock()
	appSettings.KeepConnections = true
	settingsMu.Unlock()
	plan(t, ModeProxy, 1).connectByUser()
	waitUntil(t, "the bar names the server being tried", 3*time.Second, func() bool {
		cs := state.conn.snap()
		return cs.Next == "hangs" && cs.Status == ConnConnected
	})
	Disconnect()
	waitForStatus(t, ConnIdle, 4*time.Second)
}

func TestWhatTakesASessionOfItsOwn(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "first"), fakeLink(fakeSecond, "second"), fakeLink(fakeWorks, "the first again"))
	p := smooth(t, 1)
	if why := p.unfit(state.conn.snap(), sessionParts{}); why == "" {
		t.Error("with nothing up")
	}
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	up, parts := state.conn.snap(), state.conn.sessionParts
	if why := p.unfit(up, parts); why != "" {
		t.Errorf("an ordinary change: %s", why)
	}
	if why := smooth(t, 2).unfit(up, parts); why == "" {
		t.Error("the same server")
	}
	unsure := up
	unsure.Checking = true
	if why := p.unfit(unsure, parts); why == "" {
		t.Error("while the connection is still being checked")
	}
	tun := *p
	tun.mode = ModeTUN
	if why := tun.unfit(up, parts); why == "" {
		t.Error("into the other mode")
	}
	settingsMu.Lock()
	appSettings.HttpPort = unusedPort(t)
	settingsMu.Unlock()
	if why := p.unfit(up, parts); why == "" {
		t.Error("with another local port")
	}
	// And it is made the ordinary way, on the new port.
	if !connectNow(p) || state.conn.snap().EntryName != "second" || state.conn.snap().HTTPPort == up.HTTPPort {
		t.Errorf("state = %+v", state.conn.snap())
	}
}

// ── the connections left behind ──────────────────────────────────────────────

// An earlier server's connection with nothing in it, one in use, the tunnel's
// questions for names, and what is left after an hour.
func TestConnectionsLeftLyingAreClosed(t *testing.T) {
	l := newLeg("old")
	s := newLegSwitch(l)
	s.tunnel = &tunnelShape{dns: "198.51.100.53"}
	open := func(dest string) (*relay, net.Conn) {
		here, there := net.Pipe()
		r := s.begin(here)
		r.dest.Store(&dest)
		return r, there
	}
	closed := func(there net.Conn) bool {
		there.SetReadDeadline(time.Now().Add(20 * time.Millisecond)) //nolint:errcheck
		_, err := there.Read(make([]byte, 1))
		ne, ok := err.(net.Error)
		return !ok || !ne.Timeout()
	}
	long := time.Now().Add(-2 * relayQuiet)
	forgotten, a := open("198.51.100.1:443")
	forgotten.quiet = long
	used, b := open("198.51.100.1:443")
	used.quiet = long
	used.down.Add(100)
	names, c := open("198.51.100.53:853")
	names.up.Add(10) // asked just now
	if n, _ := s.look(l, false, time.Time{}); n != 4-1 {
		t.Errorf("%d open", n)
	}
	if !closed(a) || closed(b) || closed(c) {
		t.Errorf("closed: forgotten %v, in use %v, names %v", closed(a), closed(b), closed(c))
	}
	s.look(l, false, time.Time{})
	if !closed(c) {
		t.Error("the questions for names stay on the old server")
	}

	// After an hour a trickle does not count as use.
	trickle, d := open("198.51.100.1:443")
	busy, e := open("198.51.100.1:443")
	trickle.quiet, busy.quiet = long, long
	trickle.udp.Add(200)
	busy.udp.Add(trickleBytes + 1)
	s.look(l, true, time.Time{})
	if !closed(d) || closed(e) {
		t.Errorf("after an hour closed: trickle %v, busy %v", closed(d), closed(e))
	}
}

// What a connection waits for, and which ones are left on a server that has
// stopped answering.
func TestAConnectionThatWaitsForItsAnswer(t *testing.T) {
	l := newLeg("old")
	s := newLegSwitch(l)
	open := func(sent, back int64) *relay {
		here, there := net.Pipe()
		t.Cleanup(func() { there.Close() })
		r := s.begin(here)
		r.up.Add(sent)
		r.back.Add(back)
		return r
	}
	now := time.Now()
	after := func(d time.Duration, since time.Time) time.Duration { return s.unanswered(now.Add(d), since) }
	open(0, 0) // has asked for nothing
	played := open(100, 5000)
	if d := after(0, time.Time{}); d != 0 {
		t.Errorf("nothing waits, and yet for %s", d)
	}
	asks := open(300, 0)
	after(0, time.Time{})
	played.back.Add(5000) // the others go on
	if d := after(4*time.Second, time.Time{}); d != 4*time.Second {
		t.Errorf("a request 4 s old waits for %s", d)
	}
	// The server has answered a check asked later: it is that site.
	checked := now.Add(5 * time.Second)
	if d := after(6*time.Second, checked); d != 0 {
		t.Errorf("after a check: %s", d)
	}
	asks.up.Add(10) // a question of its own again
	after(7*time.Second, checked)
	if d := after(11*time.Second, checked); d != 4*time.Second {
		t.Errorf("asked again: %s", d)
	}
	asks.back.Add(600)
	if d := after(12*time.Second, checked); d != 0 {
		t.Errorf("answered: %s", d)
	}
	udp := open(30, 0)
	udp.assoc.Store(&udpAssoc{})
	after(13*time.Second, checked)
	if d := after(20*time.Second, checked); d != 0 {
		t.Errorf("a UDP flow waits for %s", d)
	}
}

func TestAnAbandonedServerKeepsWhatItStillServes(t *testing.T) {
	withFakeEngines(t)
	prev := legLook
	legLook = 10 * time.Millisecond
	t.Cleanup(func() { legLook = prev })
	for _, serves := range []bool{true, false} {
		l := newLeg("old")
		s := newLegSwitch(l)
		open := func() (*relay, func() bool) {
			here, there := net.Pipe()
			r := s.begin(here)
			return r, func() bool { // is it closed
				there.SetReadDeadline(time.Now().Add(20 * time.Millisecond)) //nolint:errcheck
				_, err := there.Read(make([]byte, 1))
				return err == io.EOF
			}
		}
		waiting, a := open()
		waiting.up.Add(300)
		idle, b := open()
		idle.back.Add(5000)
		used, c := open()
		s.unanswered(time.Now().Add(-time.Minute), time.Time{})
		if serves {
			used.back.Add(5000)
		}
		s.follow(newLeg("new"))
		s.abandon(l, time.Now().Add(-relayAbandoned))
		if !a() || !b() || c() == serves {
			t.Errorf("serves %v: closed: waiting %v, idle %v, in use %v", serves, a(), b(), c())
		}
		if serves {
			if oldLegs(s) != 1 {
				t.Fatal("the server is gone, and a connection was in use on it")
			}
			s.mu.Lock()
			used.heard = time.Now().Add(-relayAbandoned)
			s.mu.Unlock()
			waitUntil(t, "it is closed when nothing comes back any more", time.Second, c)
		}
		s.mu.Lock()
		clear(l.relays) // relayCountedConn's part
		s.mu.Unlock()
		waitUntil(t, "the server is gone", time.Second, func() bool { return oldLegs(s) == 0 })
	}
}

func TestAnEarlierServerThatStopsAnsweringIsLeft(t *testing.T) {
	withFakeEngines(t)
	prevLook, prevAsk := legLook, legAsk
	legLook, legAsk = 10*time.Millisecond, 30*time.Millisecond
	t.Cleanup(func() { legLook, legAsk = prevLook, prevAsk })
	l := newLeg("old")
	l.ask = func() *http.Transport { return makeSharedTransport(unusedPort(t), "", "") }
	s := newLegSwitch(l)
	here, there := net.Pipe()
	s.begin(here)
	s.follow(newLeg("new"))
	there.SetReadDeadline(time.Now().Add(20 * time.Second)) //nolint:errcheck
	if _, err := there.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the connection on it: %v, want it closed", err)
	}
	waitUntil(t, "it is gone", time.Second, func() bool { return oldLegs(s) == 0 })
}

// ── the tunnel ───────────────────────────────────────────────────────────────

// A connection of ours that comes back out of the tunnel is not sent round again.
func TestOurOwnConnectionIsNotTakenBackIn(t *testing.T) {
	engine, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	requests := make(chan []byte, 4)
	go func() {
		for {
			c, err := engine.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 64)
				io.ReadFull(c, buf[:3])     //nolint:errcheck
				c.Write([]byte{0x05, 0x00}) //nolint:errcheck
				n, _ := c.Read(buf)
				requests <- buf[:n]
			}()
		}
	}()
	to := legTo(engine.Addr().(*net.TCPAddr).Port)
	to.now.servers = []string{"198.51.100.7"}
	port, err := startCountingForwarder(t.Context(), "127.0.0.1", 0, to, relayLabelTUN)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(last byte) (passed bool) {
		c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write([]byte{0x05, 0x01, 0x00})                                       //nolint:errcheck
		io.ReadFull(c, make([]byte, 2))                                         //nolint:errcheck
		c.Write([]byte{0x05, 0x01, 0x00, 0x01, 198, 51, 100, last, 0x01, 0xBB}) //nolint:errcheck
		select {
		case b := <-requests:
			return len(b) > 0
		case <-time.After(3 * time.Second):
			t.Fatal("the engine heard nothing, not even the end")
			return false
		}
	}
	tried, other := to.expect("198.51.100.8"), to.expect("198.51.100.10")
	if !ask(9) || to.cameBack(tried) {
		t.Error("a site was refused")
	}
	if ask(7) || to.cameBack(tried) {
		t.Error("the present server's own address went to the engine")
	}
	if ask(8) || !to.cameBack(tried) || to.cameBack(other) {
		t.Error("the address of the server being tried went to the engine")
	}
	to.forget(tried)
	if !ask(8) || ask(10) {
		t.Error("it is refused after the attempt is over")
	}
}

func TestATunnelFitsAnotherServer(t *testing.T) {
	withFakeEngines(t)
	vision := mustNode(t, "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=reality&pbk=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm8&sni=example.com&flow=xtls-rprx-vision#v")
	plain := mustNode(t, "trojan://secret@198.51.100.2:443#p")
	session := tunSession()
	tunnel := newTunnelShape(session, "vair-test", 1081, []*link.Node{vision})
	if tunnel == nil {
		t.Fatal("no files")
	}
	defer tunnel.dropFiles()
	cfg := hybridTUNConfig(session, []*link.Node{vision}, "vair-test", 1081)
	tunnel.builtAs(cfg)
	if !enginecfg.HasServerFiles(cfg) || tunnel.dns == "" {
		t.Fatalf("files %v, DNS %q", enginecfg.HasServerFiles(cfg), tunnel.dns)
	}
	if strings.Contains(tunnel.key, "198.51.100.1") {
		t.Error("the configuration has the server's address in it")
	}
	if _, ok := tunnel.fits([]*link.Node{plain}); !ok {
		t.Error("another server takes another tunnel")
	}

	// What it leads to follows the servers in use and the one being tried.
	first, second := newLeg("v"), newLeg("p")
	first.nodes, first.servers = []*link.Node{vision}, vision.Dials()
	second.nodes, second.servers = []*link.Node{plain}, plain.Dials()
	legs := newLegSwitch(first)
	legs.tunnel = tunnel
	has := func(file, what string) bool { return strings.Contains(tunnel.last[file], what) }
	check := func(when string, one, two, noQUIC bool) {
		t.Helper()
		if err := tunnel.lead(legs); err != nil {
			t.Fatal(err)
		}
		if has("vpn-servers.srs", "198.51.100.1/32") != one || has("vpn-servers.srs", "198.51.100.2/32") != two || has("vpn-no-udp.srs", "udp") != noQUIC {
			t.Errorf("%s: %v", when, tunnel.last)
		}
	}
	check("at first", true, false, true)
	tried := legs.expect("198.51.100.2")
	check("while it is tried", true, true, true)
	legs.begin(nopConn{})
	legs.follow(second)
	legs.forget(tried)
	check("after the change", true, true, false)
	legs.drop(first, "test")
	check("when the first is over", false, true, false)

	// The block takes so many addresses, and would leave out one in use.
	var many []string
	for i := range api.MaxServerIPs {
		many = append(many, fmt.Sprintf("203.0.113.%d", i+1))
	}
	tried = legs.expect(many...)
	if err := tunnel.lead(legs); err == nil || has("vpn-servers.srs", "203.0.113.1/32") {
		t.Errorf("nine servers at once: %v", err)
	}
	legs.forget(tried)

	settingsMu.Lock()
	appSettings.IPv6Mode = enginecfg.IPv6Direct
	settingsMu.Unlock()
	if _, ok := tunnel.fits([]*link.Node{plain}); ok {
		t.Error("it fits with another setting")
	}
}

type nopConn struct{ net.Conn }

func (nopConn) Close() error { return nil }

func TestPublicIPv4(t *testing.T) {
	for host, want := range map[string]bool{
		"198.51.100.1": true, "192.168.1.5": false, "10.0.0.1": false, "127.0.0.1": false,
		"2001:db8::1": false, "example.com": false, "": false, "169.254.1.1": false,
	} {
		if publicIPv4(host) != want {
			t.Errorf("%q: %v", host, !want)
		}
	}
}

// New connections go to a server picked by hand before it has answered. Should it
// not, they are answered by the one in use, and what is open there has not noticed.
func TestNewConnectionsDoNotWaitForTheCheck(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "works"), fakeLink(fakeSecond, "second"), fakeLink(fakeSilent, "silent"), fakeLink(fakeRefuses, "refuses"))
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	legs := state.conn.legs
	first := legs.present()
	read, _ := stream(t)
	read()
	for row, name := range map[int]string{2: "silent", 3: "refuses"} {
		p := smooth(t, row)
		p.ahead = true
		over := make(chan bool, 1)
		go func() { over <- connectNow(p) }()
		if name == "silent" {
			waitUntil(t, "new connections go there", 2*time.Second, func() bool { return legs.present() != first })
			begun := time.Now()
			if got := serverNow(t); got != fakeWorks {
				t.Errorf("%s: a connection made meanwhile is answered by %q", name, got)
			}
			if took := time.Since(begun); took > aheadFor+time.Second {
				t.Errorf("%s: after %s", name, took)
			}
		}
		if <-over || p.kept == nil {
			t.Fatalf("%s: connected, %+v", name, state.conn.snap())
		}
		if legs.present() != first || serverNow(t) != fakeWorks || lines(read, 60) != fakeWorks {
			t.Errorf("%s: the connection is not as it was", name)
		}
	}
	p := smooth(t, 1)
	p.ahead = true
	if !connectNow(p) || serverNow(t) != fakeSecond || lines(read, 60) != fakeWorks {
		t.Errorf("not moved: %+v", state.conn.snap())
	}
}

// One that did not answer its last check is not trusted that far.
func TestAServerThatFailedItsPingIsCheckedFirst(t *testing.T) {
	withFakeEngines(t, fakeLink(fakeWorks, "works"), fakeLink(fakeSecond, "second"))
	for status, want := range map[Status]bool{StatusFailed: false, StatusOK: true, StatusPending: true} {
		p := plan(t, ModeProxy, 1)
		p.entries[0].mu.Lock()
		p.entries[0].PingStatus = status
		p.entries[0].mu.Unlock()
		if p.byHand(); p.ahead != want || !p.inPlace {
			t.Errorf("%s: %+v", status, p.ahead)
		}
	}
}
