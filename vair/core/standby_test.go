package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// A server that dies with connections open on it is replaced in the connection
// that is up: the port programs use never closes, and those connections end at
// once instead of hanging.
func TestADeadServerIsReplacedInPlace(t *testing.T) {
	refused, took, read := leaveDying(t, "/stream", func(s *autoSupervisor) {
		s.health.asked = time.Now().Add(-time.Hour)
	})
	if took > 7*time.Second { // one check, and the change
		t.Errorf("it took %s", took)
	}
	if got := lines(read, 100000); got != "" {
		t.Errorf("the open connection goes on through %q", got)
	}
	if refused != 0 {
		t.Errorf("the port was closed %d times", refused)
	}
	for row, want := range []Status{StatusFailed, StatusFailed, StatusOK} {
		if e, _ := memEntry("connect-t", row); e.snap().PingStatus != want {
			t.Errorf("row %d is %q, want %q", row, e.snap().PingStatus, want)
		}
	}
}

// One that takes no new connections and goes on serving an old one. The bytes of
// that one used to speak for the server for two minutes, and then it was cut
// with the rest.
func TestAServerThatTakesNoNewConnectionsIsLeft(t *testing.T) {
	var asked atomic.Bool
	_, took, read := leaveDying(t, "/stream?outlives", func(s *autoSupervisor) {
		s.health.asked = time.Now().Add(-livenessSuspectRecheck)
		proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(state.conn.snap().HTTPPort))
		go func() {
			tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
			if resp, err := tr.RoundTrip(httptest.NewRequest("GET", "http://site.invalid/who", nil)); err == nil {
				resp.Body.Close()
			}
			asked.Store(true) // it has its end, and a program would ask again
		}()
	})
	if took > livenessSuspectAfter+7*time.Second {
		t.Errorf("it took %s", took)
	}
	waitUntil(t, "the request nobody answers is ended", time.Second, asked.Load)
	if got := lines(read, 100); got != fakeMortal {
		t.Errorf("the connection it still served has ended or moved: %q", got)
	}
}

// leaveDying has AUTO on a server that dies with a connection to path open on it,
// until another has taken its place. refused is how often the port programs use
// was closed meanwhile.
func leaveDying(t *testing.T, path string, dies func(*autoSupervisor)) (refused int32, took time.Duration, read func() string) {
	t.Helper()
	dead := filepath.Join(t.TempDir(), "dead")
	t.Setenv("VAIR_FAKE_DEAD", dead)
	withScratchTab(t, "connect-t")
	withFakeEngines(t, fakeLink(fakeMortal, "dies"), fakeLink(fakeSilent, "silent"), fakeLink(fakeSecond, "second"))
	withNetwork(t, func() bool { return true })
	withAutoSettings(t, func(s *AppSettings) {
		s.AutoConnect, s.AutoTabs, s.AutoMode, s.AutoRankMode = true, []string{"connect-t"}, "proxy", rankByDelay
		s.AutoFailThreshold, s.AutoMaxLatencyMs, s.AutoMinDwellSec = 1, 0, intp(0)
	})
	for row, delay := range []int64{10, 20, 30} {
		setResult(t, "connect-t", row, delay, 0)
	}
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatal(state.conn.snap().ErrMsg)
	}
	before := state.conn.snap()
	engine := state.conn.legs.now.engines[0]
	read, _ = streamOf(t, path)
	if got := read(); got != fakeMortal {
		t.Fatalf("the stream begins on %q", got)
	}
	port := net.JoinHostPort("127.0.0.1", fmt.Sprint(before.HTTPPort))
	var closed atomic.Int32
	watching, watched := context.WithCancel(t.Context())
	defer watched()
	go func() {
		for watching.Err() == nil {
			if c, err := net.Dial("tcp", port); err != nil {
				closed.Add(1)
			} else {
				c.Close()
			}
			time.Sleep(25 * time.Millisecond)
		}
	}()

	s := newAutoSupervisor()
	autoWant.Store(true)
	s.on, s.pool = true, []string{"connect-t"}
	if err := os.WriteFile(dead, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	died := time.Now()
	s.health.follow(before)
	dies(s)
	for state.conn.snap().Session == before.Session {
		if time.Since(died) > 15*time.Second {
			t.Fatalf("still on it: %+v", state.conn.snap())
		}
		s.round()
		s.wait()
	}
	cs := state.conn.snap()
	if cs.EntryName != "second" || cs.Status != ConnConnected || cs.HTTPPort != before.HTTPPort || !autoOwns(cs) {
		t.Errorf("state = %+v", cs)
	}
	took = time.Since(died)
	if got := serverNow(t); got != fakeSecond {
		t.Errorf("a new connection goes to %q", got)
	}
	if path == "/stream" {
		select {
		case <-engine.gone:
		case <-time.After(3 * time.Second):
			t.Error("the dead server's engine is left running")
		}
	}
	return closed.Load(), took, read
}

// slowAnswers is a stand whose present server takes so long for each request.
func (st *autoStand) slowAnswers() *atomic.Int64 {
	var delay atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Duration(delay.Load())):
		}
		w.WriteHeader(204)
	}))
	st.t.Cleanup(proxy.Close)
	st.port = proxy.Listener.Addr().(*net.TCPAddr).Port
	return &delay
}

func TestAServerThatOnlyHesitatesIsKept(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	st.works["B"] = true
	delay := st.slowAnswers()
	session := st.up("A")
	var found *connPlan
	beside := st.beside
	st.beside = func(ctx context.Context, c autoCand, mode ConnMode) (*connPlan, error) {
		p, err := beside(ctx, c, mode)
		found = p
		return p, err
	}
	delay.Store(int64(askAgainAfter + 300*time.Millisecond))
	st.health.asked = time.Now().Add(-time.Hour)
	time.AfterFunc(askAgainAfter+100*time.Millisecond, func() { delay.Store(0) })
	st.autoSupervisor.round()
	if !slices.Equal(st.asked, []string{"B"}) {
		t.Errorf("asked %v, want the search to begin while it was silent", st.asked)
	}
	if st.search != nil || st.cm.snap().Session != session || st.health.fails != 0 {
		t.Errorf("the search goes on, or the server was left: %d failures", st.health.fails)
	}
	waitUntil(t, "what was found is stopped", time.Second, func() bool { return found != nil && found.ready == nil })
	st.triedAre()
	// And it is not begun again on the next hesitation.
	delay.Store(int64(askAgainAfter + 200*time.Millisecond))
	time.AfterFunc(askAgainAfter+50*time.Millisecond, func() { delay.Store(0) })
	st.health.asked = time.Now().Add(-time.Hour)
	st.autoSupervisor.round()
	if len(st.asked) != 1 {
		t.Errorf("asked %v", st.asked)
	}
}

// With nobody else answering either, the connection and what it blocks stay,
// and no server is written down as failed for an outage of the network.
func TestWhenNobodyAnswersTheConnectionStays(t *testing.T) {
	st := newAutoStand(t, "A", "B", "C")
	for i := range 3 {
		setResult(t, st.tab, i, int64(30+i), 0)
	}
	session := st.up("A")
	st.alive.Store(false)
	st.health.asked = time.Time{}
	st.round()
	cs := st.cm.snap()
	if cs.Session != session || cs.Status != ConnConnected || !cs.NoAnswer {
		t.Fatalf("state = %+v", cs)
	}
	st.triedAre()
	for i := range 3 {
		e, _ := memEntry(st.tab, i)
		if e.snap().PingStatus != StatusOK || pauseLeft(rawAt(st.tab, i)) != 0 {
			t.Errorf("row %d: %q, paused for %s", i, e.snap().PingStatus, pauseLeft(rawAt(st.tab, i)))
		}
	}
	// While that lasts the searches come further apart, and the server that is
	// up goes on being checked.
	asked := len(st.asked)
	st.health.asked = time.Time{}
	st.round()
	if len(st.asked) != asked || !time.Now().Before(st.rest) {
		t.Errorf("searched again at once: %v", st.asked)
	}
	// One of the others is back first: one check more, not all of them.
	st.works["C"] = true
	st.rest = time.Time{}
	st.health.asked = time.Time{}
	st.autoSupervisor.round()
	waitUntil(t, "the search ends", 2*time.Second, func() bool { return st.search == nil || st.search.over() })
	st.autoSupervisor.round()
	st.triedAre("C")
	if st.on() != "C" {
		t.Errorf("on %q", st.on())
	}
	// Or the present one is.
	st.works["C"] = false
	st.up("A")
	st.pauses.clear()
	st.health.asked = time.Time{}
	st.round()
	st.alive.Store(true)
	st.health.asked = time.Time{}
	st.round()
	if cs := st.cm.snap(); cs.NoAnswer || cs.EntryName != "A" {
		t.Errorf("state = %+v", cs)
	}
}

// A server the present connection cannot be moved to is reached by a new one.
func TestAServerThatTakesAConnectionOfItsOwn(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	st.works["B"] = true
	st.beside = func(context.Context, autoCand, ConnMode) (*connPlan, error) {
		return nil, fmt.Errorf("%w: the settings of the tunnel have changed", errNewSession)
	}
	st.up("A")
	st.alive.Store(false)
	st.health.asked = time.Time{}
	st.round()
	st.triedAre("B")
}

// A network that comes back after the checks have failed brings everybody back,
// the present server too.
func TestAServerThatIsBackBeforeAnotherIsFoundIsKept(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	st.works["B"] = true
	session := st.up("A")
	st.alive.Store(false)
	st.health.asked = time.Time{}
	beside, goOn := st.beside, make(chan struct{})
	st.beside = func(ctx context.Context, c autoCand, mode ConnMode) (*connPlan, error) {
		<-goOn
		return beside(ctx, c, mode)
	}
	st.autoSupervisor.round()
	close(goOn)
	waitUntil(t, "B is found", time.Second, st.search.over)
	st.alive.Store(true)
	st.health.told = time.Now().Add(-5 * time.Second)
	st.autoSupervisor.round()
	st.triedAre()
	if st.cm.snap().Session != session || st.search != nil || st.health.fails != 0 {
		t.Errorf("left, or not at rest: %d failures", st.health.fails)
	}
}

// One whose engine ends while it waits is passed over; the others were not asked
// for its sake, and are now.
func TestAStandbyWhoseEngineEnds(t *testing.T) {
	st := newAutoStand(t, "A", "B", "C")
	for i := range 3 {
		setResult(t, st.tab, i, int64(30+i), 0)
	}
	st.works["B"], st.works["C"] = true, true
	gone := make(chan struct{})
	close(gone)
	beside := st.beside
	st.beside = func(ctx context.Context, c autoCand, mode ConnMode) (*connPlan, error) {
		p, err := beside(ctx, c, mode)
		if c.entry.snap().Name == "B" {
			p.ready.leg.engines = []*engineProc{{gone: gone}}
		}
		return p, err
	}
	st.up("A")
	st.alive.Store(false)
	st.health.asked = time.Time{}
	st.round()
	st.triedAre("C")
	if !slices.Equal(st.asked, []string{"B", "C"}) || pauseLeft(rawAt(st.tab, 1)) == 0 {
		t.Errorf("asked %v, B is paused for %s", st.asked, pauseLeft(rawAt(st.tab, 1)))
	}
}

func TestTheUserEndsASearch(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 1, 60, 0)
	st.works["B"] = true
	st.up("A")
	st.lookAround(st.cm.snap(), readAutoRules(), userConnGen.Load())
	f := st.search
	waitUntil(t, "B is found", time.Second, f.over)
	p := f.found
	noteUserConnAction()
	waitUntil(t, "it is stopped", time.Second, func() bool { return p.ready == nil })
	if r := f.take(); r.found != nil {
		t.Error("it is still offered")
	}
}

// The best is asked alone; the next follow when it fails or takes long, and no
// more than a few run at a time.
func TestTheOrderOfASearch(t *testing.T) {
	st := newAutoStand(t, "A", "B", "C", "D", "E", "F")
	for i := range 6 {
		setResult(t, st.tab, i, int64(10*(i+1)), 0)
	}
	st.up("A")
	var open, most atomic.Int32
	hangs := map[string]bool{"C": true, "D": true}
	works := map[string]bool{"E": true}
	st.beside = func(ctx context.Context, c autoCand, _ ConnMode) (*connPlan, error) {
		name := c.entry.snap().Name
		st.mu.Lock()
		st.asked = append(st.asked, name)
		st.mu.Unlock()
		most.Store(max(most.Load(), open.Add(1)))
		defer open.Add(-1)
		switch {
		case hangs[name]:
			<-ctx.Done()
			return nil, ctx.Err()
		case works[name]:
			return &connPlan{entries: []*ConfigEntry{c.entry}, ready: &besideLeg{leg: newLeg(name)}}, nil
		}
		return nil, errNoAnswer
	}
	began := time.Now()
	st.lookAround(st.cm.snap(), readAutoRules(), userConnGen.Load())
	f := st.search
	waitUntil(t, "it is over", 6*time.Second, func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.ended })
	if want := []string{"B", "C", "D", "E"}; !slices.Equal(st.asked, want) {
		t.Errorf("asked %v, want %v", st.asked, want)
	}
	if took := time.Since(began); took < standbyStep || took > 3*standbyStep {
		t.Errorf("it took %s", took)
	}
	if most.Load() > standbyWidth {
		t.Errorf("%d at a time", most.Load())
	}
	r := f.take()
	if r.found == nil || r.cand.entry.snap().Name != "E" || len(r.silent) != 1 || r.apart || r.more {
		t.Errorf("result %+v", r)
	}
}

// ── one question ─────────────────────────────────────────────────────────────

func TestAQuestionIsAskedTwiceAtOnce(t *testing.T) {
	var n atomic.Int32
	answer := func(n int32, w http.ResponseWriter, r *http.Request) {}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(n.Add(1), w, r) }))
	defer srv.Close()
	hang := func(r *http.Request) { <-r.Context().Done() }
	ask := func(within time.Duration) (ok bool, slow int, took time.Duration, why string) {
		n.Store(0)
		start := time.Now()
		ok, rtt, why := askThrough(t.Context(), question{address: srv.URL, by: func() *http.Transport { return &http.Transport{} }, within: within, slow: func() { slow++ }})
		if ok != (rtt > 0) || ok != (why == "") {
			t.Errorf("ok %v, round trip %s, why %q", ok, rtt, why)
		}
		return ok, slow, time.Since(start), why
	}

	if ok, slow, took, why := ask(checkWithin); !ok || slow != 0 || n.Load() != 2 || took > time.Second {
		t.Errorf("a server that answers: %v after %s, %d requests, %q", ok, took, n.Load(), why)
	}
	// The first connection hangs, as one lost packet makes it.
	answer = func(n int32, _ http.ResponseWriter, r *http.Request) {
		if n == 1 {
			hang(r)
		}
	}
	if ok, slow, took, why := ask(checkWithin); !ok || slow != 1 || took < askAgainAfter || took > askAgainAfter+time.Second {
		t.Errorf("the first hangs: %v after %s, told %d times, %q", ok, took, slow, why)
	}
	answer = func(_ int32, _ http.ResponseWriter, r *http.Request) { hang(r) }
	if ok, slow, took, _ := ask(2 * time.Second); ok || slow != 1 || took < 1900*time.Millisecond || took > 2500*time.Millisecond {
		t.Errorf("nothing answers: %v after %s, told %d times", ok, took, slow)
	}
	// Two failures at once are two, and soon.
	answer = func(_ int32, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) }
	if ok, slow, took, why := ask(checkWithin); ok || slow != 1 || n.Load() != 2 || took < askAgainPause || took > askAgainAfter || why != "the check address answered HTTP 502" {
		t.Errorf("refused: %v after %s, %d requests, told %d times, %q", ok, took, n.Load(), slow, why)
	}
}

// ── the addresses ────────────────────────────────────────────────────────────

func TestAnAddressIsRememberedForASilentTunnel(t *testing.T) {
	prev := underBlockLookups
	var asked int
	underBlockLookups = func() (bootstrapWay, bool) {
		way := func(context.Context, string, string) ([]net.IP, error) { asked++; return nil, errors.New("no answer") }
		return bootstrapWay{https: way, plain: way}, true
	}
	defer func() { underBlockLookups = prev }()
	const host = "standby.example.test"
	remember := func(ago time.Duration) {
		serverIPCache.Lock()
		serverIPCache.m[host] = serverIPs{ips: []net.IP{net.IPv4(198, 51, 100, 9)}, at: time.Now().Add(-ago)}
		serverIPCache.Unlock()
	}
	defer func() { serverIPCache.Lock(); delete(serverIPCache.m, host); serverIPCache.Unlock() }()
	known := func() bool { ips, _ := lookupServerIP(t.Context(), host); return len(ips) == 1 }
	remember(time.Hour)
	if known() || asked == 0 {
		t.Error("an hour old, and not asked for again")
	}
	silentTunnel.Add(1)
	defer silentTunnel.Add(-1)
	if asked = 0; !known() || asked != 0 {
		t.Error("the tunnel is silent, and the address was asked for through it")
	}
	remember(25 * time.Hour)
	if known() {
		t.Error("a day old is taken")
	}
}

// ── the comparison (race.go) ─────────────────────────────────────────────────

// With two failures in a row asked for, one check is enough when the server was
// silent for the whole of it and another has answered meanwhile.
func TestASilentServerIsLeftAfterOneCheckWhenAnotherAnswers(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	settingsMu.Lock()
	appSettings.AutoFailThreshold = 2
	settingsMu.Unlock()
	st.works["B"] = true
	delay := st.slowAnswers()
	st.up("A")
	delay.Store(int64(time.Minute))
	st.health.asked = time.Now().Add(-time.Hour)
	began := time.Now()
	st.autoSupervisor.round()
	st.triedAre("B")
	if took := time.Since(began); took > checkWithin+time.Second {
		t.Errorf("it took %s", took)
	}
}

// Found only after that check, the other one ends the next, and the present server
// is asked once more: a network that is back brings both of them back.
func TestTheLastWordIsThePresentServers(t *testing.T) {
	for _, isBack := range []bool{true, false} {
		st := newAutoStand(t, "A", "B")
		setResult(t, st.tab, 0, 30, 0)
		setResult(t, st.tab, 1, 60, 0)
		settingsMu.Lock()
		appSettings.AutoFailThreshold = 2
		settingsMu.Unlock()
		st.works["B"] = true
		beside, goOn := st.beside, make(chan struct{})
		st.beside = func(ctx context.Context, c autoCand, mode ConnMode) (*connPlan, error) {
			<-goOn
			return beside(ctx, c, mode)
		}
		delay := st.slowAnswers()
		session := st.up("A")
		cs := st.cm.snap()
		st.health.follow(cs)
		st.lookAround(cs, readAutoRules(), userConnGen.Load())
		st.autoSupervisor.on, st.pool = true, []string{st.tab}
		delay.Store(int64(time.Minute))
		st.health.asked = time.Now().Add(-checkWithin)
		st.health.silent, st.health.fails = st.health.asked, 1
		time.AfterFunc(300*time.Millisecond, func() {
			if isBack {
				delay.Store(0)
			}
			close(goOn)
		})
		began := time.Now()
		st.autoSupervisor.round()
		took := time.Since(began)
		if isBack {
			st.triedAre()
			if st.cm.snap().Session != session || st.health.fails != 0 || took > time.Second {
				t.Errorf("it is back, and was left or has failures: %d, after %s", st.health.fails, took)
			}
		} else if st.triedAre("B"); took > lastWord+time.Second {
			t.Errorf("it took %s", took)
		}
	}
}
