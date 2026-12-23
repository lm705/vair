package core

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vair/internal/history"
	"vair/internal/link"
)

// withServers has every test of a configuration go to answer instead of through
// an engine.
func withServers(t *testing.T, answer func(ctx context.Context, n *link.Node) error) {
	t.Helper()
	prev := throughServer
	throughServer = func(ctx context.Context, n *link.Node, ttl time.Duration, use func(context.Context, *http.Transport) error) error {
		if err := answer(ctx, n); err != nil {
			return err
		}
		return use(ctx, &http.Transport{})
	}
	t.Cleanup(func() { throughServer = prev })
}

func withNetwork(t *testing.T, up func() bool) {
	t.Helper()
	prev := networkLooksUp
	networkLooksUp = up
	lastNetworkSeen.Store(0)
	t.Cleanup(func() { networkLooksUp = prev; lastNetworkSeen.Store(0) })
}

// localPing makes the ping address one of this machine's own.
func localPing(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	t.Cleanup(srv.Close)
	withProxySettings(t, func(s *AppSettings) { s.PingTestURL = srv.URL })
}

func TestWhichTestsRunTogether(t *testing.T) {
	for _, c := range []struct {
		first, then testKind
		tab         string // of the second; the first is on "a"
		runs, stops bool   // the second runs; it stops the first
	}{
		{testPing, testSpeed, "b", false, false},
		{testPing, testExit, "a", true, false},
		{testPing, testOne, "a", true, false},
		{testOne, testPing, "a", true, false},
		{testExit, testExit, "b", false, false},
		{testSites, testSites, "b", false, false},
		{testSites, testPing, "a", true, false},
		// The background test gives a tab up, and only that one.
		{testAuto, testPing, "a", true, true},
		{testAuto, testSpeed, "b", true, false},
		{testFresh, testSpeed, "a", true, true},
		{testAuto, testExit, "a", true, false},
		{testAuto, testFresh, "b", false, false},
		{testPing, testAuto, "a", false, false},
		{testPing, testAuto, "b", true, false},
	} {
		first := beginTest(c.first, "a")
		then := beginTest(c.then, c.tab)
		if (then != nil) != c.runs || first.stopped() != c.stops {
			t.Errorf("%s on a, then %s on %s: runs %v, stops the first %v", c.first, c.then, c.tab, then != nil, first.stopped())
		}
		if then != nil {
			then.end()
		}
		first.end()
	}
}

// A stopped test begins no more servers and is over when those under way are.
func TestAStoppedTestIsOverWhenItsLastServerIs(t *testing.T) {
	run := beginTest(testPing, "a")
	var begun atomic.Int32
	let := make(chan struct{})
	go func() {
		run.each(100, 3, func(int) { begun.Add(1); <-let }, nil)
		run.end()
	}()
	waitFor(t, "three under way", func() bool { return begun.Load() == 3 })
	if stopTests(overTab("b")) || run.stopped() {
		t.Fatal("stopped by another tab")
	}
	if !stopTests(overTab("a")) || !run.stopped() {
		t.Fatal("not stopped")
	}
	if waitTests(50*time.Millisecond, overTab("a")) {
		t.Fatal("said to be over with three servers under way")
	}
	close(let)
	if !waitTests(5*time.Second, overTab("a")) {
		t.Fatal("never over")
	}
	if n := begun.Load(); n != 3 {
		t.Errorf("%d servers begun, want the three", n)
	}
}

// STOP is not a failure: the row shows the result it had, and neither the
// database nor the history hears of it. Every stop used to count as a failed
// check of the servers under way, which pushed them down AUTO's ranking.
func TestAStoppedTestLeavesTheRowAsItWas(t *testing.T) {
	const tab = "stopped-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	localPing(t)
	PasteChunk(tab, configLines("AAA"))
	e := setResult(t, tab, 0, 80, 12)
	asked := make(chan struct{})
	withServers(t, func(ctx context.Context, _ *link.Node) error {
		close(asked)
		<-ctx.Done()
		return ctx.Err()
	})
	run := beginTest(testSpeed, tab)
	go func() { run.row(e, tab, testSpeed); run.end() }()
	<-asked
	if s := e.snap(); s.PingStatus != StatusTestingPing || s.SpeedMBps != 0 {
		t.Fatalf("under way: %+v", s)
	}
	run.stop()
	waitTests(5*time.Second, overTab(tab))
	if s := e.snap(); s.PingStatus != StatusOK || s.Delay != 80 || s.SpeedStatus != StatusOK || s.SpeedMBps != 12 {
		t.Errorf("after the stop: %s %d, %s %v", s.PingStatus, s.Delay, s.SpeedStatus, s.SpeedMBps)
	}
	if n := samplesFor(e.snap().Raw); n != 0 {
		t.Errorf("%d checks in the history", n)
	}
}

// A failed check goes into the history, unless it is this computer that failed.
func TestWhatCountsAgainstAServer(t *testing.T) {
	const tab = "counts-test"
	withScratchTab(t, tab)
	localPing(t)
	PasteChunk(tab, configLines("AAA"))
	e, _ := memEntry(tab, 0)
	up := true
	withNetwork(t, func() bool { return up })
	test := func(answer error) (string, int) {
		history.ResetForTest()
		withServers(t, func(context.Context, *link.Node) error { return answer })
		run := beginTest(testOne, tab)
		run.row(e, tab, testPing)
		run.end()
		return string(e.snap().PingStatus), samplesFor(e.snap().Raw)
	}
	if st, n := test(errors.New("no answer")); st != string(StatusFailed) || n != 1 {
		t.Errorf("a dead server: %s, %d checks", st, n)
	}
	if st, n := test(engineFault{errors.New("xray not found")}); st != string(StatusFailed) || n != 0 {
		t.Errorf("no engine: %s, %d checks", st, n)
	}
	setResult(t, tab, 0, 55, 0)
	up = false
	if st, n := test(errors.New("no answer")); st != string(StatusOK) || n != 0 {
		t.Errorf("no network: %s, %d checks — the row was not the server's to lose", st, n)
	}
	lastNetworkSeen.Store(0)
	if err := PingAll("", "", nil); err != errNoNetwork {
		t.Errorf("PING ALL without a network: %v", err)
	}
}

// Two tests of one row: the later one has it.
func TestTheLaterTestHasTheRow(t *testing.T) {
	const tab = "two-tests"
	withScratchTab(t, tab)
	history.ResetForTest()
	localPing(t)
	PasteChunk(tab, configLines("AAA"))
	e := setResult(t, tab, 0, 80, 0)
	var calls atomic.Int32
	let := make(chan struct{})
	withServers(t, func(ctx context.Context, _ *link.Node) error {
		if calls.Add(1) == 1 {
			<-let
			return errors.New("the first one's answer")
		}
		return nil
	})
	first, second := beginTest(testPing, tab), beginTest(testOne, tab)
	over := make(chan struct{})
	go func() { first.row(e, tab, testPing); first.end(); close(over) }()
	waitFor(t, "the first under way", func() bool { return calls.Load() == 1 })
	second.row(e, tab, testPing)
	second.end()
	close(let)
	<-over
	if s := e.snap(); s.PingStatus != StatusOK || s.PingErr != "" {
		t.Errorf("row: %s %q", s.PingStatus, s.PingErr)
	}
	if n := samplesFor(e.snap().Raw); n != 1 {
		t.Errorf("%d checks in the history, want the later one", n)
	}
}

// The results of a tab are cleared while a test of it is under way: what that
// one finds is not put back.
func TestALateResultDoesNotReachAClearedRow(t *testing.T) {
	const tab = "late-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	localPing(t)
	PasteChunk(tab, configLines("AAA"))
	e, _ := memEntry(tab, 0)
	asked, let := make(chan struct{}), make(chan struct{})
	withServers(t, func(context.Context, *link.Node) error { close(asked); <-let; return nil })
	run := beginTest(testPing, tab)
	over := make(chan struct{})
	go func() { run.row(e, tab, testPing); run.end(); close(over) }()
	<-asked
	resetTabResultsMem(tab)
	close(let)
	<-over
	if s := e.snap(); s.PingStatus != StatusPending || samplesFor(s.Raw) != 0 {
		t.Errorf("row %s, %d checks", s.PingStatus, samplesFor(s.Raw))
	}
}

// PING ALL goes down the table as it stands: it went in the list's own order
// whenever nothing was filtered, so the rows at the top waited for the rest.
func TestPingAllGoesInTheOrderOnScreen(t *testing.T) {
	const tab = "order-test"
	withScratchTab(t, tab)
	localPing(t)
	withProxySettings(t, func(s *AppSettings) { s.PingConcurrency = 1 })
	PasteChunk(tab, configLines("B", "C", "A"))
	var mu sync.Mutex
	var order []string
	withServers(t, func(_ context.Context, n *link.Node) error {
		mu.Lock()
		order = append(order, n.Name)
		mu.Unlock()
		return nil
	})
	if err := PingAll("name", "", nil); err != nil {
		t.Fatal(err)
	}
	if !waitTests(10*time.Second, overTab(tab)) {
		t.Fatal("not over")
	}
	if want := []string{"A", "B", "C"}; !reflect.DeepEqual(order, want) {
		t.Errorf("tested in the order %v", order)
	}
}

// A tab that AUTO chooses from and that asks for a test after its refresh was
// tested for both, one after the other.
func TestARefreshedTabIsTestedOnce(t *testing.T) {
	const tab = "refresh-once"
	withScratchTab(t, tab)
	localPing(t)
	PasteChunk(tab, configLines("A", "B"))
	state.mu.Lock()
	tabLocked(tab).AutoRefreshTest = "ping"
	state.mu.Unlock()
	withAutoSettings(t, func(s *AppSettings) { s.AutoConnect, s.AutoPingRefresh, s.AutoTabs = true, true, []string{tab} })
	withRankMode(t, rankByDelay)
	var mu sync.Mutex
	var asked []string
	withServers(t, func(_ context.Context, n *link.Node) error {
		mu.Lock()
		asked = append(asked, n.Name)
		mu.Unlock()
		return nil
	})
	testAfterRefresh(tab, true)
	slices.Sort(asked)
	if want := []string{"A", "B"}; !reflect.DeepEqual(asked, want) {
		t.Errorf("tested: %v", asked)
	}
	if p := AutoSweep(); p.Running || p.Done != 2 || p.Total != 2 {
		t.Errorf("the panel's count: %+v", p)
	}
	// Not for AUTO, and not a scheduled refresh: a RELOAD tests nothing.
	settingsMu.Lock()
	appSettings.AutoConnect = false
	settingsMu.Unlock()
	resetTabResultsMem(tab)
	asked = nil
	testAfterRefresh(tab, false)
	if len(asked) != 0 {
		t.Errorf("a RELOAD tested %v", asked)
	}
	testAfterRefresh(tab, true)
	if len(asked) != 2 {
		t.Errorf("the tab's own test: %v", asked)
	}
}

// The test after a refresh waits for a PING ALL of the tab instead of being
// left out.
func TestTheTestAfterARefreshWaitsItsTurn(t *testing.T) {
	const tab = "refresh-turn"
	withScratchTab(t, tab)
	localPing(t)
	PasteChunk(tab, configLines("A"))
	state.mu.Lock()
	tabLocked(tab).AutoRefreshTest = "ping"
	state.mu.Unlock()
	var asked atomic.Int32
	withServers(t, func(context.Context, *link.Node) error { asked.Add(1); return nil })
	pingAll := beginTest(testPing, tab)
	over := make(chan struct{})
	go func() { testAfterRefresh(tab, true); close(over) }()
	time.Sleep(50 * time.Millisecond)
	if asked.Load() != 0 {
		t.Error("ran beside PING ALL")
	}
	pingAll.end()
	<-over
	if asked.Load() != 1 {
		t.Errorf("%d servers tested after it", asked.Load())
	}
}

// A server that takes the connection and sends nothing held SPEED ALL until its
// timeout: STOP is at once.
func TestAStalledDownloadStopsAtOnce(t *testing.T) {
	stalled := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		once.Do(func() { close(stalled) })
		<-r.Context().Done()
	}))
	defer srv.Close()
	withProxySettings(t, func(s *AppSettings) { s.SpeedTestURL, s.SpeedDurationSec = srv.URL, 10 })
	ctx, stop := context.WithCancel(context.Background())
	go func() { <-stalled; stop() }()
	start := time.Now()
	if _, err := measureSpeed(ctx, &http.Transport{}, nil); err == nil {
		t.Error("a speed from nothing")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("stopped after %s", d)
	}
}

// Two engines started together are never given one port: the second found the
// first one's listener there and measured the wrong server through it.
func TestAPortIsNotGivenTwice(t *testing.T) {
	seen := map[int]bool{}
	for range 40 {
		p, err := findFreePort()
		if err != nil {
			t.Fatal(err)
		}
		if seen[p] {
			t.Fatalf("port %d given twice", p)
		}
		seen[p] = true
	}
}

// ── the service check ────────────────────────────────────────────────────────

func TestTheServiceCheckRunsOnceAtATimeAndStops(t *testing.T) {
	const tab = "sites-test"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("A", "B"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	withAutoSettings(t, func(s *AppSettings) {
		s.UnlockServices = []UnlockServiceDef{{ID: "x", Name: "X", URL: srv.URL}}
	})
	hold := make(chan struct{})
	withServers(t, func(ctx context.Context, n *link.Node) error {
		select {
		case <-hold:
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	})
	check := func() string { return UnlockCheck(tab, "", "", nil, nil, nil, []string{"x"}) }
	if why := check(); why != "" {
		t.Fatal(why)
	}
	first := unlockLast.unlockSweep
	if why := check(); why == "" {
		t.Error("a second check beside the first")
	}
	UnlockCancel()
	waitTests(5*time.Second, ofKind(testSites))
	if p := UnlockState(); p.Running || p.Done != 0 || len(p.Rows) != 2 || len(p.Rows[0].State) != 0 {
		t.Errorf("after the stop: %+v", p)
	}
	close(hold)
	if why := check(); why != "" {
		t.Fatal(why)
	}
	if unlockLast.unlockSweep == first {
		t.Error("the new check writes to the rows of the old one")
	}
	waitTests(5*time.Second, ofKind(testSites))
	p := UnlockState()
	if p.Running || p.Done != 2 || p.Rows[0].State["x"] != string(unlockOpen) || !p.Rows[1].Done {
		t.Errorf("the second check: %+v", p)
	}
	// A refresh gave the server another name; the answer is still about it.
	if raw := link.SetNodeName(p.Rows[0].Raw, "renamed"); !unlockOpens(raw, "x") {
		t.Error("the filter lost the answer with the name")
	}
}

func TestWhatAnAnswerThatIsNotAboutTheServerSays(t *testing.T) {
	plain := unlockService{}
	open, blocked := unlockService{OpenIf: []string{"yes"}}, unlockService{BlockedIf: []string{"no"}}
	for _, c := range []struct {
		s      unlockService
		status int
		body   string
		cut    bool
		want   unlockState
	}{
		{plain, 429, "", false, unlockFailed}, // too many requests: said to everybody
		{plain, 503, "", false, unlockFailed},
		{plain, 451, "", false, unlockBlocked},
		{plain, 404, "", false, unlockBlocked},
		{blocked, 503, "no", false, unlockBlocked},
		{open, 401, "yes", false, unlockOpen},
		{open, 200, "?", false, unlockBlocked},
		// It broke off before the marker could come.
		{open, 200, "?", true, unlockFailed},
		{blocked, 200, "?", true, unlockFailed},
		{blocked, 200, "?", false, unlockOpen},
		{plain, 200, "?", true, unlockOpen},
	} {
		if got := c.s.verdict(c.status, c.body, c.cut); got != c.want {
			t.Errorf("%+v, HTTP %d %q cut %v: %s, want %s", c.s, c.status, c.body, c.cut, got, c.want)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("cf-mitigated", "challenge")
		w.WriteHeader(403)
	}))
	defer srv.Close()
	if got := probeService(context.Background(), srv.Client(), unlockService{URL: srv.URL}); got != unlockFailed {
		t.Errorf("a robot check: %s", got)
	}
}
