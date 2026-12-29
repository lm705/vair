package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vair/internal/history"
	"vair/internal/link"
)

// autoStand is a supervisor over a tab of its own. A connect succeeds for the
// servers in works and leaves a session that answers its checks while alive is
// set; a test finds the servers in answers.
type autoStand struct {
	*autoSupervisor
	t       *testing.T
	tab     string
	works   map[string]bool
	tried   []string
	asked   []string // beside the connection that was up
	alive   atomic.Bool
	port    int
	mu      sync.Mutex
	answers map[string]bool
	tested  int
}

func newAutoStand(t *testing.T, names ...string) *autoStand {
	t.Helper()
	st := &autoStand{autoSupervisor: newAutoSupervisor(), t: t, tab: "auto-stand", works: map[string]bool{}, answers: map[string]bool{}}
	withScratchTab(t, st.tab)
	history.ResetForTest()
	localPing(t)
	withNetwork(t, func() bool { return true })
	withServers(t, func(_ context.Context, n *link.Node) error {
		st.mu.Lock()
		defer st.mu.Unlock()
		st.tested++
		if !st.answers[n.Name] {
			return errors.New("no answer")
		}
		return nil
	})
	PasteChunk(st.tab, configLines(names...))
	withAutoSettings(t, func(s *AppSettings) {
		s.AutoConnect, s.AutoTabs, s.AutoMode, s.AutoRankMode = true, []string{st.tab}, "proxy", rankByDelay
		s.AutoFailThreshold, s.AutoMaxLatencyMs, s.AutoMinDwellSec = 1, 0, intp(0)
		s.TunnelCheckURL = "http://check.invalid/204"
	})
	st.alive.Store(true)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !st.alive.Load() {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}))
	t.Cleanup(proxy.Close)
	st.port = proxy.Listener.Addr().(*net.TCPAddr).Port
	st.connect = func(c autoCand, _ ConnMode, _ int64, _ string) bool {
		name := c.entry.snap().Name
		st.tried = append(st.tried, name)
		if !st.works[name] {
			st.is(ConnState{Status: ConnError})
			return false
		}
		autoSession.Store(st.up(name))
		return true
	}
	st.beside = func(_ context.Context, c autoCand, mode ConnMode) (*connPlan, error) {
		name := c.entry.snap().Name
		st.mu.Lock()
		st.asked = append(st.asked, name)
		st.mu.Unlock()
		if !st.works[name] {
			return nil, errNoAnswer
		}
		return &connPlan{entries: []*ConfigEntry{c.entry}, mode: mode, ready: &besideLeg{leg: newLeg(name)}}, nil
	}
	cm := st.cm
	cm.mu.Lock()
	prev, facts := cm.state, cm.startedWith
	cm.startedWith = nil
	cm.mu.Unlock()
	t.Cleanup(func() {
		stopTests(overTab(st.tab))
		waitTests(5*time.Second, overTab(st.tab))
		cm.mu.Lock()
		cm.state, cm.startedWith = prev, facts
		cm.mu.Unlock()
		autoWant.Store(false)
		autoForce.Store(false)
		autoTestFirst.Store(false)
		autoLiveRtt.Store(0)
		(&autoPauses{}).publish()
	})
	st.is(ConnState{Status: ConnIdle})
	autoWant.Store(true)
	autoTestFirst.Store(false)
	return st
}

// round is one of the supervisor's, and the one that takes the result of the
// search it has begun.
func (st *autoStand) round() {
	st.autoSupervisor.round()
	if f := st.search; f != nil {
		waitUntil(st.t, "the search is over", 5*time.Second, f.over)
		st.autoSupervisor.round()
	}
}

func (st *autoStand) is(cs ConnState) {
	st.cm.mu.Lock()
	st.cm.state = cs
	st.cm.mu.Unlock()
}

// up makes a session of the server, an hour old, and returns its number.
func (st *autoStand) up(name string) uint64 {
	_, raw := rawOf(st.tab, name)
	cs := ConnState{Status: ConnConnected, Mode: ModeProxy, HTTPPort: st.port, EntryName: name, ConnTab: st.tab, ConnRaw: raw,
		Session: lastSession.Add(1), StartedAt: time.Now().Add(-time.Hour)}
	st.is(cs)
	return cs.Session
}

func (st *autoStand) on() string { return st.cm.snap().EntryName }

func (st *autoStand) triedAre(want ...string) {
	st.t.Helper()
	if !reflect.DeepEqual(st.tried, want) && len(st.tried)+len(want) > 0 {
		st.t.Errorf("tried %v, want %v", st.tried, want)
	}
	st.tried = nil
}

// rounds goes round until done, waiting for the tests a round starts.
func (st *autoStand) rounds(n int) {
	for range n {
		st.round()
		waitTests(10*time.Second, ofKind(testAuto))
	}
}

func TestADeadServerIsLeftForTheBestOfTheOthers(t *testing.T) {
	st := newAutoStand(t, "A", "B", "C")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 90, 0)
	setResult(t, st.tab, 2, 60, 0)
	st.works["B"], st.works["C"] = true, true
	st.up("A") // by hand
	st.rounds(3)
	st.triedAre() // it answers
	if autoLiveRtt.Load() < 1 {
		t.Error("the panel has no round trip")
	}
	st.alive.Store(false)
	st.health.asked = time.Time{}
	st.round()
	st.triedAre("C")
	if e, _ := memEntry(st.tab, 0); e.snap().PingStatus != StatusFailed {
		t.Error("the dead server keeps its good result")
	}
	if pauseLeft(rawAt(st.tab, 0)) == 0 {
		t.Error("the dead server is not paused")
	}
	if got := autoOwns(st.cm.snap()); !got {
		t.Error("AUTO does not know the connection for its own")
	}
}

func rawAt(tab string, idx int) string { e, _ := memEntry(tab, idx); return e.snap().Raw }

// With nowhere to go a dead server is not hung up on: the connection and the
// block it holds stay, and the bar says that nothing answers. The panel used to
// go on saying "connected".
func TestTheOnlyServerIsKeptAndSaysThatItIsSilent(t *testing.T) {
	st := newAutoStand(t, "A")
	setResult(t, st.tab, 0, 30, 0)
	session := st.up("A")
	st.alive.Store(false)
	st.round()
	cs := st.cm.snap()
	if cs.Session != session || !cs.NoAnswer {
		t.Fatalf("session %d (was %d), no answer %v", cs.Session, session, cs.NoAnswer)
	}
	st.triedAre()
	if why := AutoSwitch(); why != switchNoCandidates || autoForce.Load() {
		t.Errorf("Switch now: %q", why)
	}
	// It is back: the mark goes.
	st.alive.Store(true)
	st.health.asked = time.Time{}
	st.round()
	if st.cm.snap().NoAnswer {
		t.Error("still marked silent")
	}
	// Dead for the session, but it answers a test: the session is what broke.
	st.alive.Store(false)
	st.answers["A"], st.works["A"] = true, true
	st.health.asked = time.Time{}
	st.round()
	st.triedAre("A")
	if st.cm.snap().Session == session {
		t.Error("not connected again")
	}
}

// Without a network nothing answers, and no server is to blame.
func TestWithoutANetworkNothingIsLeftOrTried(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	st.works["A"], st.works["B"] = true, true
	up := false
	networkLooksUp = func() bool { return up }
	session := st.up("A")
	st.alive.Store(false)
	for range 3 {
		st.health.asked = time.Time{}
		st.round()
	}
	if cs := st.cm.snap(); cs.Session != session || cs.NoAnswer || st.health.fails != 0 {
		t.Errorf("connected: %+v, %d failures counted", cs, st.health.fails)
	}
	st.is(ConnState{Status: ConnIdle})
	st.rounds(3)
	st.triedAre()
	if st.tested != 0 {
		t.Errorf("%d servers tested", st.tested)
	}
	if s := setResult(t, st.tab, 1, 60, 0); s.snap().PingStatus != StatusOK {
		t.Error("marked failed")
	}
	up = true
	st.rounds(2)
	st.triedAre("A")
}

// The first connection is made to the best of the tested, and a pool in which
// nothing answered last time is tested before it is tried again.
func TestThePoolIsTestedBeforeItIsChosenFrom(t *testing.T) {
	st := newAutoStand(t, "A", "B", "C")
	st.answers["B"], st.works["B"] = true, true
	st.round()
	st.triedAre() // the test comes first
	waitTests(10*time.Second, ofKind(testAuto))
	if st.tested != 3 {
		t.Fatalf("%d servers tested", st.tested)
	}
	st.round()
	st.triedAre("B")

	// All of them failed, as saved yesterday.
	st.is(ConnState{Status: ConnIdle})
	st.lastTest = time.Time{}
	for i := range 3 {
		e, _ := memEntry(st.tab, i)
		autoNoteFailureOn(e, st.tab, "no answer")
	}
	st.tested = 0
	st.rounds(2)
	if st.tested != 3 {
		t.Errorf("%d servers tested again", st.tested)
	}
	st.triedAre("B")

	// Nothing answers still: tried, and not tested in every round.
	st.answers["B"], st.works["B"] = false, false
	st.is(ConnState{Status: ConnIdle})
	st.lastTest = time.Time{}
	e, _ := memEntry(st.tab, 1)
	autoNoteFailureOn(e, st.tab, "no answer")
	st.tested = 0
	for range 6 {
		st.nextTry = time.Time{}
		st.rounds(1)
	}
	if st.tested != 3 {
		t.Errorf("%d tests of a pool that is down", st.tested)
	}
	if len(st.tried) < 3 {
		t.Errorf("tried only %v", st.tried)
	}
}

// Switching AUTO on tests the servers and then connects, also over old results:
// the test and the first connection used to run at once, in either order.
func TestSwitchingOnTestsFirst(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	st.answers["B"], st.works["A"], st.works["B"] = true, true, true
	isolateSettings(t)
	settingsMu.Lock()
	appSettings.AutoConnect = false
	settingsMu.Unlock()
	SetAuto(true)
	st.round()
	st.triedAre()
	waitTests(10*time.Second, ofKind(testAuto))
	st.round()
	st.triedAre("B")
	SetAuto(false)
	if s := st.cm.snap().Status; s != ConnConnected {
		t.Errorf("AUTO off: %s", s)
	}
}

// A choice of other tabs moves AUTO's own connection and leaves one made by
// hand. Which one it is goes by the session: a flag for "AUTO connected this"
// could still be up when the user's connect had replaced it.
func TestAChoiceOfOtherTabsMovesOnlyAutosOwn(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	st.works["B"] = true
	state.mu.Lock()
	tabLocked(st.tab).ExcludeFilter = []string{"A"}
	state.mu.Unlock()
	st.up("A")
	st.rounds(2)
	st.triedAre()
	autoSession.Store(st.up("A"))
	st.rounds(2)
	st.triedAre("B")
}

// "Switch now" takes the best of the others and is spent.
func TestSwitchNowLeavesTheServer(t *testing.T) {
	st := newAutoStand(t, "A", "B", "C")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	setResult(t, st.tab, 2, 90, 0)
	st.works["A"], st.works["C"] = true, true
	st.up("A")
	if why := AutoSwitch(); why != "" {
		t.Fatal(why)
	}
	st.rounds(3)
	st.triedAre("B", "C")
	if autoForce.Load() || st.on() != "C" {
		t.Errorf("on %s, request left standing: %v", st.on(), autoForce.Load())
	}
}

// With nobody else answering, the user is told that nothing has come of it.
func TestSwitchNowWithNobodyAnswering(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	st.works["A"] = true
	st.up("A")
	st.connect = func(autoCand, ConnMode, int64, string) bool { return false } // beside A, which stays
	said := told(t)
	if why := AutoSwitch(); why != "" {
		t.Fatal(why)
	}
	st.rounds(1)
	if st.on() != "A" || len(said) != 1 || <-said != notifyNotSwitched(true) {
		t.Errorf("on %s, not told", st.on())
	}
}

// Pressed while AUTO is leaving the server by itself, or followed by a request of
// the user's own, it does not move the connection a second time.
func TestSwitchNowIsNotCarriedOutTwice(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	connect := st.connect
	st.connect = func(c autoCand, m ConnMode, gen int64, why string) bool {
		AutoSwitch()
		return connect(c, m, gen, why)
	}
	st.works["A"], st.works["B"] = true, true
	st.up("A")
	st.alive.Store(false)
	st.round()
	st.alive.Store(true)
	st.rounds(2)
	st.triedAre("B")

	if AutoSwitch(); !autoForce.Load() {
		t.Fatal("not asked for")
	}
	noteUserConnAction()
	st.rounds(2)
	st.triedAre()
}

// Of two servers the other is the one that was silent the last time, and it is
// asked at once: a test of the pool first took ten seconds. Among many the test
// comes first, as nothing speaks for any of them.
func TestTheOneThatFailedBeforeIsAskedAtOnce(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 1, 60, 0)
	autoNoteFailure(st.tab, rawAt(st.tab, 0), "no traffic")
	st.pauses.add(rawAt(st.tab, 0))
	st.works["A"] = true
	st.up("B")
	st.alive.Store(false)
	st.lookEarly(st.cm.snap(), readAutoRules(), userConnGen.Load())
	if st.search == nil {
		t.Fatal("no search on the first suspicion")
	}
	waitUntil(t, "the search is over", 5*time.Second, st.search.over)
	st.rounds(2)
	if st.on() != "A" || st.tested != 0 {
		t.Errorf("on %s, %d servers tested", st.on(), st.tested)
	}

	var many []autoCand
	for range autoMaxAttempts + 1 {
		many = append(many, autoCand{rank: 2})
	}
	if searchable(many) || !searchable(many[1:]) {
		t.Error("the search is to go without a test exactly when it asks all of them")
	}
	many[0].rank = 0
	if !searchable(many) {
		t.Error("one answered its last test")
	}
}

// With nobody answering it stays where it is. When the server there is silent too,
// that is the network, and none of the others is put aside for it.
func TestSwitchNowStaysWhenNobodyAnswers(t *testing.T) {
	for silent, aside := range map[bool]int{false: 2, true: 0} {
		t.Run(fmt.Sprintf("silent %v", silent), func(t *testing.T) {
			st := newAutoStand(t, "A", "B", "C")
			setResult(t, st.tab, 0, 30, 0)
			setResult(t, st.tab, 1, 60, 0)
			setResult(t, st.tab, 2, 90, 0)
			st.connect = func(c autoCand, _ ConnMode, _ int64, _ string) bool {
				if !st.leaving.works {
					t.Error("the server in use is given up for one that is not known to answer")
				}
				st.tried = append(st.tried, c.entry.snap().Name)
				return false // and the connection that is up stays (connPlan.stay)
			}
			session := st.up("A")
			markNoAnswer(st.cm, session, silent)
			autoForce.Store(true)
			st.switchNow(st.cm.snap(), readAutoRules(), userConnGen.Load())
			st.triedAre("B", "C")
			if cs := st.cm.snap(); cs.Session != session || cs.Status != ConnConnected || autoForce.Load() {
				t.Errorf("%+v, request left standing: %v", cs, autoForce.Load())
			}
			if n := len(st.pauses.until); n != aside {
				t.Errorf("%d servers put aside, want %d", n, aside)
			}
		})
	}
}

// A slow server is left for a faster one only.
func TestASlowServerIsLeftForAFasterOneOnly(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 500, 0)
	setResult(t, st.tab, 1, 490, 0)
	st.works["B"] = true
	settingsMu.Lock()
	appSettings.AutoMaxLatencyMs = 100
	settingsMu.Unlock()
	cs := func() ConnState { st.up("A"); return st.cm.snap() }()
	autoLiveRtt.Store(500)
	st.health.fails, st.lastTest = 1, time.Now()
	r := readAutoRules()
	st.tooSlow(cs, r, userConnGen.Load(), "too slow 500ms")
	st.triedAre()
	setResult(t, st.tab, 1, 50, 0)
	r.dwell = 2 * time.Hour
	st.tooSlow(cs, r, userConnGen.Load(), "too slow 500ms")
	st.triedAre() // it has not been there for long enough
	r.dwell = 0
	st.tooSlow(cs, r, userConnGen.Load(), "too slow 500ms")
	st.triedAre("B")
	if e, _ := memEntry(st.tab, 0); e.snap().PingStatus != StatusOK {
		t.Error("a slow server is written down as failed")
	}
}

// What a check of one session found says nothing about the next.
func TestACheckOfAReplacedSessionCountsForNothing(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	st.up("A")
	old := st.cm.snap()
	old.Session--
	autoLiveRtt.Store(0)
	if v, _, _ := st.health.check(t.Context(), old, st.cm, checkWithin, nil); v != linkUnknown || autoLiveRtt.Load() != 0 {
		t.Errorf("verdict %d, round trip %d", v, autoLiveRtt.Load())
	}
}

// The servers put aside are known by what they are, not by their names: a
// refresh of the source numbers the names again.
func TestAPauseHoldsThroughARename(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	raw := rawAt(st.tab, 0)
	st.pauses.add(raw)
	renamed := link.SetNodeName(raw, "A - 2")
	if pauseLeft(renamed) == 0 {
		t.Error("the pause was lost with the name")
	}
	if c := autoCandidates([]string{st.tab}, renamed, nil); len(c) != 1 || c[0].entry.snap().Name != "B" {
		t.Errorf("%d candidates beside the renamed one", len(c))
	}
	st.pauses.add(raw)
	if d := pauseLeft(raw); d < 50*time.Second || d > time.Minute {
		t.Errorf("the second pause is %s", d)
	}
	st.pauses.lift(raw)
	st.pauses.add(raw)
	if d := pauseLeft(raw); d < 110*time.Second {
		t.Errorf("the third, after a connect: %s", d)
	}
	st.pauses.forgive(raw)
	st.pauses.add(raw)
	if d := pauseLeft(raw); d > 30*time.Second {
		t.Errorf("after the server has held: %s", d)
	}
}

// A tab chosen while AUTO is on has its servers tested; those of the others keep
// their results.
func TestAChosenTabIsTested(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	st.up("A")
	st.rounds(2)
	if st.tested != 0 {
		t.Fatalf("%d servers tested before", st.tested)
	}
	settingsMu.Lock()
	appSettings.AutoTabs = []string{st.tab, "main"}
	settingsMu.Unlock()
	st.answers["B"] = true
	st.rounds(3)
	if st.tested != 1 {
		t.Errorf("%d servers tested, want the one without a result", st.tested)
	}
	if e, _ := memEntry(st.tab, 1); e.snap().PingStatus != StatusOK {
		t.Error("no result on it")
	}
}

// A click on a server in the panel, whose list was read before a refresh gave it
// another name.
func TestARenamedCandidateIsStillFound(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	why := AutoConnectCand(link.SetNodeName(rawAt(st.tab, 0), "A - 2"), "proxy")
	stopConnection("")
	if strings.Contains(why, "no longer") {
		t.Error(why)
	}
	if why := AutoConnectCand("vless://11111111-1111-1111-1111-111111111111@192.0.2.99:443#x", "proxy"); !strings.Contains(why, "no longer") {
		t.Errorf("a server that is not there: %q", why)
	}
}

// A slow server is still in use while a faster one is tried: one that does not
// answer changes nothing, and a slower one is not worth trying.
func TestASlowServerStaysWhenTheFasterOneDoesNotAnswer(t *testing.T) {
	st := newAutoStand(t, "A", "B", "C")
	setResult(t, st.tab, 0, 500, 0)
	setResult(t, st.tab, 1, 50, 0)
	setResult(t, st.tab, 2, 600, 0)
	var stays []bool
	st.connect = func(c autoCand, _ ConnMode, _ int64, _ string) bool {
		st.tried = append(st.tried, c.entry.snap().Name)
		stays = append(stays, st.leaving.works)
		return false // handOver: the connection that was up still is
	}
	number := st.up("A")
	cs := st.cm.snap()
	autoLiveRtt.Store(500)
	r := readAutoRules()
	st.tooSlow(cs, r, userConnGen.Load(), "too slow 500ms")
	st.triedAre("B")
	if len(stays) != 1 || !stays[0] {
		t.Errorf("it is tried beside the one in use: %v", stays)
	}
	if now := st.cm.snap(); now.Session != number || now.Status != ConnConnected {
		t.Errorf("the connection did not stay: %+v", now)
	}
	if pauseLeft(cs.ConnRaw) > 0 {
		t.Error("the server in use is paused")
	}
	_, b := rawOf(st.tab, "B")
	if pauseLeft(b) == 0 {
		t.Error("the one that did not answer is not")
	}
	// And it is not tried again a moment later.
	autoLiveRtt.Store(500)
	st.tooSlow(cs, r, userConnGen.Load(), "too slow 500ms")
	st.triedAre()
}

// A dead server's connections are dead with it. One picked by hand and one that
// AUTO leaves for a faster one keep them only when the user wants that, each by a
// setting of its own.
func TestWhichServersAreLeftWithTheirConnectionsOpen(t *testing.T) {
	st := newAutoStand(t, "A", "B")
	setResult(t, st.tab, 0, 30, 0)
	setResult(t, st.tab, 1, 60, 0)
	st.works["B"] = true
	var open []string
	st.connect = func(c autoCand, _ ConnMode, _ int64, _ string) bool {
		open = append(open, fmt.Sprint(st.leaving.works, st.leaving.open))
		st.up(c.entry.snap().Name)
		return true
	}
	r := readAutoRules()
	for _, keep := range [][2]bool{{false, false}, {true, false}, {false, true}} {
		withAutoSettings(t, func(s *AppSettings) { s.KeepConnections, s.AutoKeepConnections = keep[0], keep[1] })
		st.up("A")
		st.switchNow(st.cm.snap(), r, userConnGen.Load())
		st.up("A")
		for st.on() == "A" { // the search, and what it has found
			st.dead(st.cm.snap(), r, userConnGen.Load(), stoppedAnswering)
			if st.search != nil {
				waitUntil(t, "the search is over", time.Second, st.search.over)
			}
		}
		st.up("A")
		autoLiveRtt.Store(500)
		st.tooSlow(st.cm.snap(), r, userConnGen.Load(), "too slow 500ms")
	}
	const cut, kept, dead = "true false", "true true", "false false"
	if want := []string{cut, dead, cut, kept, dead, cut, cut, dead, kept}; !reflect.DeepEqual(open, want) {
		t.Errorf("works and open:\n%q, want\n%q (by hand, dead, slow; with either setting on)", open, want)
	}
	if st.leaving.works || st.leaving.reason != "" {
		t.Error("the move is over, and its terms still stand")
	}
}
