package core

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"vair/internal/link"
	"vair/internal/osutil"
)

// AUTO: connects to the best of the servers it is given, and moves to another
// when the one it is on fails or gets slow. One goroutine does all of it
// (autoSupervisor); the rest of the program leaves it word in the flags below.

// autoWant is whether there should be a connection: set by every connect and by
// switching AUTO on, taken back when the user disconnects. It is not part of
// ConnState, which is replaced on every transition: a session that dies has to
// leave the wish for one behind.
var autoWant atomic.Bool

// autoSession is the session AUTO made last (ConnState.Session). A connection
// made by hand has another number, and is not moved when the choice of tabs
// changes.
var autoSession atomic.Uint64

// autoOwns reports whether AUTO made this connection.
func autoOwns(cs ConnState) bool { return cs.Session != 0 && cs.Session == autoSession.Load() }

// autoLiveRtt is the last round trip measured through the connection that is
// up, in milliseconds; 0 when there is none. The AUTO panel shows it.
var autoLiveRtt atomic.Int64

// autoForce asks for another server now, whatever the present one does ("Switch
// now").
var autoForce atomic.Bool

// autoTestFirst asks for a test of the servers before the next choice among
// them: AUTO has just been switched on.
var autoTestFirst atomic.Bool

// autoWake ends the supervisor's wait between two rounds.
var autoWake = make(chan struct{}, 1)

func autoKick() {
	select {
	case autoWake <- struct{}{}:
	default:
	}
}

// autoKickSoon is for a "Switch now" that has to wait: for the connect or the
// disconnect under way, or for the pause between two tunnels.
func autoKickSoon() { time.AfterFunc(150*time.Millisecond, autoKick) }

// ── the settings ─────────────────────────────────────────────────────────────

// autoRules are the settings of one round.
type autoRules struct {
	pool      []string      // the tabs it chooses from
	mode      ConnMode      // the one it connects in
	threshold int           // so many failed checks in a row
	budget    time.Duration // slower than this counts as failed; 0: any speed will do
	dwell     time.Duration // and not before this long on a server
	last      string        // the last server, to be tried first; empty: by rank
}

func readAutoRules() autoRules {
	r := autoRules{pool: autoPool(), mode: autoEffectiveMode(), dwell: autoMinDwell()}
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	r.threshold = autoThresholdLocked()
	r.budget = time.Duration(appSettings.AutoMaxLatencyMs) * time.Millisecond
	// Not after a chain: its last raw is the exit server, and connecting that
	// one alone put a single hop in place of the route that was built — the
	// substitution auto-connect refuses everywhere else.
	if appSettings.AutoPreferLast && len(appSettings.LastConnectedChain) <= 1 {
		r.last = appSettings.LastConnectedRaw
	}
	return r
}

// autoThresholdLocked is how many failed checks in a row mean that the server
// has failed. Caller holds settingsMu.
func autoThresholdLocked() int {
	if n := appSettings.AutoFailThreshold; n > 0 {
		return n
	}
	return 2
}

// autoKeepsOpen is the user's choice for a working server that AUTO leaves.
func autoKeepsOpen() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.AutoKeepConnections
}

// autoHealthInterval is the time between two checks of the connection.
func autoHealthInterval() time.Duration {
	settingsMu.RLock()
	s := appSettings.AutoHealthSec
	settingsMu.RUnlock()
	if s <= 0 {
		s = 15 // the default the panel and the wiki state
	}
	return time.Duration(max(s, 5)) * time.Second
}

// autoEffectiveMode is the mode AUTO connects in (resolveAutoMode).
func autoEffectiveMode() ConnMode {
	settingsMu.RLock()
	m, sel, last := appSettings.AutoMode, appSettings.SelectedMode, appSettings.LastConnectedMode
	settingsMu.RUnlock()
	// TUN without the rights it needs used to become proxy here, silently: no
	// TUN kill-switch, and every program that ignores the system proxy went out
	// directly while the setting said TUN. The supervisor now says so and does
	// not connect (autoNeedsAdmin).
	return resolveAutoMode(m, sel, last)
}

// resolveAutoMode is that order of preference, and nothing else.
//
// The AUTO setting first, because it is explicit. Then the proxy/tun pill on
// the main window — the one the user can see — because "follow the main window"
// means the control, not the history: the two disagree for as long as someone
// selects a mode without connecting in it, and AUTO used to bring servers up in
// TUN while every control on screen said proxy. The mode of the last session
// last, for a profile written before the pill was recorded.
func resolveAutoMode(auto, pill, last string) ConnMode {
	for _, m := range []string{auto, pill, last} {
		switch ConnMode(m) {
		case ModeProxy:
			return ModeProxy
		case ModeTUN:
			return ModeTUN
		}
	}
	return ModeProxy
}

// ── the supervisor ───────────────────────────────────────────────────────────

// autoSupervisor runs whether AUTO is on or off: off, it only watches the
// connection (watchIdle). Its fields are its goroutine's own.
type autoSupervisor struct {
	cm      *connManager
	proxy   proxyGuardState
	on      bool       // AUTO was on in the last round
	health  linkHealth // of the connection that is up
	pauses  autoPauses
	nextTry time.Time // no connecting before: the last round of attempts failed

	pool    []string // the tabs in the last round
	newTabs bool     // others have been chosen since, and not been tested

	lastTest  time.Time     // of the whole pool, by the supervisor itself
	testPause time.Duration // before the next, while no server answers

	// connect makes one connection and reports whether it carries traffic
	// (connectTo). The caller holds actionMu.
	connect func(c autoCand, mode ConnMode, gen int64, reason string) bool

	// beside starts a server beside the connection that is up and has it answer
	// (startStandby).
	beside func(ctx context.Context, c autoCand, mode ConnMode) (*connPlan, error)
	search *standbySearch // the one under way

	inVain int       // searches in a row that found nobody (nobody)
	rest   time.Time // and no other before this

	leaving autoLeaving // the server a move is under way from
	stay    time.Time   // and not before this, after one that found no other

	again   time.Duration // between two checks when the first failed; 0: none are made
	learned time.Time     // when the servers' addresses were (learnAddresses)
	lastTUN time.Time     // when the last tunnel was made; a change within one makes none
	offline bool          // the lack of a network has been said
}

// autoLeaving is how a server is left.
type autoLeaving struct {
	reason string // for the panel
	ended  string // for the session log
	asked  bool   // by the user, who is told when nothing comes of it
	// works: it goes on answering, and stays in use when none of the others does
	// (connPlan.inPlace, stay). open leaves the connections that are open on it.
	works, open bool
	// ahead has new connections go to the first of the others before it has answered
	// (connPlan.ahead).
	ahead bool
	// only are the servers worth leaving it for while it is still in use, by
	// link; nil for any.
	only map[string]bool
	// ready is the server to go to first, running already (standby.go); nil when
	// it has been taken.
	ready *connPlan
}

func newAutoSupervisor() *autoSupervisor {
	s := &autoSupervisor{cm: state.conn}
	s.connect, s.beside = s.connectTo, s.startStandby
	return s
}

// startAutoSupervisor runs the supervisor for the life of the program.
func startAutoSupervisor() {
	s := newAutoSupervisor()
	for {
		// Measured across the wait, not across the whole round: a round can hold a
		// check of a dead server, which takes as long as its timeouts allow.
		// Measured end to end, that read as "the machine was away for 10 s", and
		// the count of failed checks started again every time.
		waited := osutil.SinceBoot()
		s.wait()
		if gap, away := sleptThrough(waited, autoRound); away {
			// Nothing from before the gap describes the connection now: two checks
			// that failed while a laptop was shut cost it a working tunnel.
			vlog("info", "the machine was away for %s — health counters start again", gap.Round(time.Second))
			s.callOff()
			s.health, s.nextTry = linkHealth{}, time.Time{}
			continue
		}
		s.round()
	}
}

// autoRound is how often the supervisor looks around, and autoGlance how often
// it looks at the connection's counters meanwhile.
const (
	autoRound  = 2 * time.Second
	autoGlance = autoRound / 4
)

// wait is the time between two rounds. It ends early when somebody has a word
// for the supervisor, or a check of the connection is due.
func (s *autoSupervisor) wait() {
	for left := autoRound; left > 0; left -= autoGlance {
		select {
		case <-time.After(autoGlance):
		case <-autoWake:
			return
		}
		if cs := s.cm.snap(); cs.Status == ConnConnected && s.again > 0 && s.health.due(cs, s.cm, s.again) {
			return
		}
	}
}

func (s *autoSupervisor) round() {
	s.again = 0
	guardSystemProxy(&s.proxy)
	mode, on := autoEffectiveMode(), AutoEnabled()
	if on && autoNeedsAdmin(mode) {
		// Set to TUN with no rights to make a tunnel: said once, and the
		// connection is watched as with AUTO off.
		autoNoteNeedsAdmin()
		on = false
	} else if on && autoAdminNoted.Swap(false) {
		broadcastAuto("idle", "", "", "") // the notice comes off the panel
	}
	if on != s.on {
		s.on, s.health = on, linkHealth{} // what one has seen is no evidence for the other
		s.callOff()
	}
	if s.search != nil && !sessionStillOurs(s.cm, s.search.session) {
		s.callOff()
	}
	if !on {
		autoForce.Store(false)
		s.mayRace(false)
		s.watchIdle()
		return
	}
	// Before the state is looked at: a connect or a disconnect by the user from
	// here on ends whatever this round begins.
	gen := userConnGen.Load()
	r := readAutoRules()
	s.followTabs(r)
	switch cs := s.cm.snap(); cs.Status {
	case ConnConnecting, ConnDisconnecting:
		if autoForce.Load() {
			autoKickSoon()
		}
	case ConnConnected:
		s.connected(cs, r, gen)
	default:
		s.disconnected(r, gen)
	}
}

// connected looks after the connection that is up: whether to keep it.
func (s *autoSupervisor) connected(cs ConnState, r autoRules, gen int64) {
	s.nextTry = time.Time{}
	if autoTestFirst.Swap(false) {
		s.test(r, rankModeUsesSpeed(), false)
	}
	if autoForce.Load() {
		s.switchNow(cs, r, gen)
		return
	}
	// The tabs were chosen anew, or an exclude filter now hides the server.
	if autoOwns(cs) && time.Since(cs.StartedAt) >= r.dwell && time.Now().After(s.stay) &&
		!autoConnInPool(cs, r.pool) && len(autoCandidates(r.pool, cs.ConnRaw, nil)) > 0 {
		vlog("info", "auto: %s is no longer among the candidates (its tab was deselected, or its exclude filter hides it) — switching", cs.EntryName)
		s.move(cs, r, gen, autoLeaving{reason: "tabs changed", ended: "auto: no longer among the candidates", works: true, open: autoKeepsOpen()})
		return
	}
	s.learnAddresses(cs, r)
	s.mayRace(replaceable(cs, r) && !cs.NoAnswer)
	s.again = checkAgain
	if s.search != nil && s.search.ready() {
		s.again = checkAgainReady
	}
	enough := r.threshold
	if cs.NoAnswer {
		enough = 1 // it has had its checks: whoever answers first is taken
	} else {
		s.inVain, s.rest = 0, time.Time{}
	}
	if s.search != nil && s.health.fails >= enough {
		s.dead(cs, r, gen, stoppedAnswering) // it has had its checks
		return
	}
	if !s.health.due(cs, s.cm, s.again) {
		return
	}
	verdict, rtt, why := s.ask(cs, r, gen)
	if verdict == linkAlive && s.search != nil {
		// The next one is begun on less suspicion.
		s.health.alarms++
		s.health.calm = time.Now().Add(min(time.Minute<<min(s.health.alarms-1, 5), 30*time.Minute))
	}
	if verdict != linkDead {
		s.callOff()
	}
	if verdict == linkUnknown {
		return
	}
	// Not for a chain: two servers in a row are slower than one, and all that
	// auto-connect does with a chain is end it.
	slow := verdict == linkAlive && r.budget > 0 && rtt > r.budget && len(cs.ChainRaws) <= 1
	if verdict == linkAlive && !slow {
		s.health.fails = 0
		// It has held for longer than the least stay, so what was wrong with it
		// before is over. The only place where that is forgiven: connecting is
		// not enough, staying up is.
		if time.Since(cs.StartedAt) > r.dwell {
			s.pauses.forgive(cs.ConnRaw)
		}
		return
	}
	s.health.fails++
	if verdict == linkDead && s.outdone() {
		s.health.fails++
		vlog("info", "auto: %s was silent for the whole check, and another server has answered: that counts as two", cs.EntryName)
	}
	reason := stoppedAnswering
	if slow {
		reason = fmt.Sprintf("too slow %dms", rtt.Milliseconds())
		vlog("warning", "auto: %s too slow (%dms > %dms) (%d/%d)", cs.EntryName, rtt.Milliseconds(), r.budget.Milliseconds(), s.health.fails, r.threshold)
	} else {
		vlog("warning", "auto: health probe failed (%d/%d) for %s: %s", s.health.fails, enough, cs.EntryName, why)
	}
	switch {
	case s.health.fails < enough || slow && s.health.fails < r.threshold:
		if verdict == linkDead {
			s.health.calm = time.Time{}
			s.lookEarly(cs, r, gen)
		}
	case slow:
		s.tooSlow(cs, r, gen, reason)
	case len(cs.ChainRaws) > 1:
		s.endChain(cs, reason)
	default:
		s.dead(cs, r, gen, reason)
	}
}

// mayRace says whether the connections may be asked of another server too.
func (s *autoSupervisor) mayRace(on bool) {
	if legs := s.cm.legsNow(); legs != nil {
		legs.mayRace(on, liveCheckURL(s.cm))
	}
}

// replaceable reports whether another server could take the place of the present
// one within the connection.
func replaceable(cs ConnState, r autoRules) bool { return r.mode == cs.Mode && len(cs.ChainRaws) <= 1 }

// lastWord is how long a server that has been silent for a whole check has to
// answer once another has. A network that comes back brings both of them back, one
// a little sooner.
const lastWord = askAgainAfter

// ask puts the present server to the question.
func (s *autoSupervisor) ask(cs ConnState, r autoRules, gen int64) (linkVerdict, time.Duration, string) {
	f := s.search
	if f == nil || s.health.silent.IsZero() {
		return s.health.check(context.Background(), cs, s.cm, checkWithin, func() { s.lookEarly(cs, r, gen) })
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	select {
	case <-f.answered:
	default:
		go func() {
			select {
			case <-f.answered:
				stop()
			case <-ctx.Done():
			}
		}()
		if v, rtt, why := s.health.check(ctx, cs, s.cm, checkWithin, nil); ctx.Err() == nil {
			return v, rtt, why
		}
	}
	return s.health.check(context.Background(), cs, s.cm, lastWord, nil)
}

// outdone reports whether the check that has just failed was a comparison: the
// server was silent for all of it, and another has answered in time for this one to
// have done it too.
func (s *autoSupervisor) outdone() bool {
	if s.search == nil || s.health.silent.IsZero() {
		return false
	}
	at := s.search.foundAt()
	return !at.IsZero() && s.health.told.Sub(at) >= time.Second
}

// switchNow leaves the present server for the best of the others, whatever the
// present one does. The request is spent when it is acted on, or when there is
// nothing to switch to: left standing, it took a connection made by hand hours
// later, when the pool next had servers.
func (s *autoSupervisor) switchNow(cs ConnState, r autoRules, gen int64) {
	if len(autoCandidates(r.pool, cs.ConnRaw, nil)) == 0 {
		autoForce.Store(false)
		return
	}
	// Making the adapter and moving the default route over and over disturbs the
	// whole system's network, so two tunnels are not made in a burst.
	if r.mode == ModeTUN && time.Since(s.lastTUN) < 4*time.Second {
		autoKickSoon()
		return
	}
	if !s.move(cs, r, gen, autoLeaving{reason: "manual switch", ended: "switched by hand", works: true, asked: true, open: keepConnectionsOpen(), ahead: true}) {
		autoKickSoon()
		return
	}
	autoForce.Store(false)
}

// tooSlow is for a server that answers, but over the latency budget. It is left
// only for one that is faster, and not before the least stay on it is over: one
// slow answer moves nothing.
func (s *autoSupervisor) tooSlow(cs ConnState, r autoRules, gen int64, reason string) {
	if left := r.dwell - time.Since(cs.StartedAt); left > 0 {
		if s.health.fails == r.threshold { // said once, or it reads as AUTO ignoring its own number
			vlog("info", "auto: staying for the minimum time on a server, %ds left", int(left.Seconds())+1)
		}
		return
	}
	leaving := autoLeaving{reason: reason, ended: "auto: " + reason, works: true, open: autoKeepsOpen()}
	// One that has left the tabs has no figure to beat: any other will do.
	if autoListed(r.pool, cs.ConnRaw) {
		leaving.only = map[string]bool{}
		for _, c := range autoFasterCandidates(r.pool, cs, s.pauses.until) {
			leaving.only[c.raw] = true
		}
	}
	if leaving.only != nil && len(leaving.only) == 0 {
		s.health.fails = 0
		broadcastAuto("health", cs.EntryName, cs.ConnRaw, "slow but best")
		// New figures may show a faster one.
		if time.Since(s.lastTest) > 30*time.Second {
			s.test(r, rankModeUsesSpeed(), false)
		}
		return
	}
	s.move(cs, r, gen, leaving)
}

// lookEarly begins the search for another server before the present one is given
// up, where the present one is one to be replaced in place.
func (s *autoSupervisor) lookEarly(cs ConnState, r autoRules, gen int64) {
	if s.search != nil || !replaceable(cs, r) || !networkLooksUp() ||
		time.Now().Before(s.health.calm) || time.Now().Before(s.rest) {
		return
	}
	others := autoCandidates(r.pool, cs.ConnRaw, nil)
	if len(others) > 0 && (searchable(others) || !s.testDue(others) && !testsRun(ofKind(testAuto))) {
		s.lookAround(cs, r, gen)
	}
}

// dead is for a server that has stopped answering: the search for another is
// begun, or its result is taken.
func (s *autoSupervisor) dead(cs ConnState, r autoRules, gen int64, reason string) {
	others := autoCandidates(r.pool, cs.ConnRaw, nil)
	if len(others) == 0 {
		s.callOff()
		s.alone(cs, gen)
		return
	}
	if s.search != nil {
		if s.search.over() {
			s.replace(cs, r, gen, reason)
		}
		return // its end is the supervisor's wake
	}
	if time.Now().Before(s.rest) {
		return
	}
	// The ping alone, also when speed decides: getting back online comes first.
	if !searchable(others) && s.testDue(others) {
		s.test(r, false, false)
	}
	if testsRun(ofKind(testAuto)) && (!searchable(others) || time.Since(s.lastTest) < 20*time.Second) {
		return
	}
	if r.mode != cs.Mode {
		s.move(cs, r, gen, autoLeaving{reason: reason, ended: "auto: " + reason})
		return
	}
	s.lookAround(cs, r, gen)
}

// replace goes from a dead server to the one the search has found.
func (s *autoSupervisor) replace(cs ConnState, r autoRules, gen int64, reason string) {
	f := s.search.take()
	s.search = nil
	if f.found != nil && time.Since(s.health.told) > 2*time.Second {
		// The search took longer than the checks. A network that was away for a
		// moment has brought everybody back, the present server with them.
		if v, _, _ := s.health.check(context.Background(), cs, s.cm, lastWord, nil); v != linkDead {
			s.health.fails = 0
			f.found.dropReady()
			return
		}
	}
	for _, c := range f.silent {
		s.pauses.add(c.raw)
		if f.found != nil { // the network is there: it is the server
			autoNoteFailureOn(c.entry, c.tabID, "did not connect")
		}
	}
	if f.lost { // there are others, not asked for its sake
		s.lookAround(cs, r, gen)
		return
	}
	if f.found == nil && !f.apart {
		s.nobody(cs, r, f)
		return
	}
	if f.found != nil {
		f.found.silent = s.health.silent
	}
	s.move(cs, r, gen, autoLeaving{reason: reason, ended: "auto: " + reason, ready: f.found})
	if f.found != nil {
		f.found.dropReady() // the user was quicker
	}
}

// nobody is for a dead server while no other answers either. The connection
// stays, and with it the tunnel and the block: nothing goes out past them, and
// whichever server is back first is found by the next check or the next search.
// The searches start an engine for each server, so they come further apart the
// longer it lasts.
func (s *autoSupervisor) nobody(cs ConnState, r autoRules, f standbyResult) {
	s.health.fails = 0
	s.rest = time.Now().Add(min(searchRest<<min(s.inVain, 5), searchRestMost))
	s.inVain++
	if f.more {
		// The rest of the pool is tested at once instead of tried by eights.
		if time.Since(s.lastTest) > s.testPause {
			s.test(r, false, false)
		}
	} else {
		// All of them at once is an outage of the network, not of each: the pauses
		// would make the next search pass over the best ones.
		s.pauses.clear()
	}
	broadcastAuto("health", cs.EntryName, cs.ConnRaw, "no other server answers")
	if f.exit {
		if markNoAnswer(s.cm, cs.Session, true) {
			vlog("warning", "auto: %s does not answer over any server — the connection stays up", cs.Exit)
			desktopNotify("Vair", notifyExitSilent(cs.Exit))
		}
	} else if markNoAnswer(s.cm, cs.Session, true) {
		vlog("warning", "auto: %s does not answer, and neither do the others — the connection stays up", cs.EntryName)
		desktopNotify("Vair", notifyNobody(cs.EntryName))
	}
}

// alone is for a dead server with no other to go to. The session may hang on
// what the server has already got over — a restart of its own, a change of
// network — so the server is asked with an engine of its own: when it answers,
// the connection is made again. When it does not, the connection is kept, with
// the block it holds, and says that nothing answers.
func (s *autoSupervisor) alone(cs ConnState, gen int64) {
	s.health.fails = 0
	e, tab, ok := memEntryByRaw(cs.ConnTab, cs.ConnRaw)
	if ok && cs.Exit != "" {
		// The server alone would say nothing about the exit.
		c := autoCand{entry: e, tabID: tab, raw: cs.ConnRaw}
		ctx, done := beginAttempt(gen)
		p, err := s.beside(ctx, c, cs.Mode)
		done()
		if err == nil {
			s.take(cs, "auto: the connection stopped answering", func() bool {
				s.leaving = autoLeaving{ready: p}
				defer func() { s.leaving = autoLeaving{} }()
				return s.connect(c, cs.Mode, gen, "reconnected")
			})
			p.dropReady()
			return
		}
	} else if ok {
		if n, err := testableNode(cs.ConnRaw); err == nil && pingOutsideTable(context.Background(), n) >= 0 {
			vlog("info", "auto: %s answers outside the connection — connecting again", cs.EntryName)
			s.take(cs, "auto: the connection stopped answering", func() bool {
				return s.connect(autoCand{entry: e, tabID: tab, raw: cs.ConnRaw}, cs.Mode, gen, "reconnected")
			})
			return
		}
	}
	if markNoAnswer(s.cm, cs.Session, true) {
		autoNoteFailure(cs.ConnTab, cs.ConnRaw, "no traffic")
		vlog("warning", "auto: %s does not answer, and there is no other candidate — the connection stays up", cs.EntryName)
		desktopNotify("Vair", notifyNoOther(cs.EntryName))
	}
}

// endChain ends a chain that has stopped answering.
//
// AUTO picks one configuration out of a pool; a chain is a route the user built
// by hand — through this country, then that one — and there is nothing in the
// pool to rebuild it from. A single hop in its place would still say
// "connected", quietly weaker than what was asked for.
func (s *autoSupervisor) endChain(cs ConnState, reason string) {
	s.health.fails = 0
	blocked := trafficHeldNow()
	desktopNotify("Vair", notifyChainGone(cs.EntryName, blocked))
	why := "the chain stopped responding"
	if !blocked {
		why += " — connection closed (auto-connect does not rebuild a chain)"
	}
	connectionLost(why, sameSession(cs))
	// And it stays ended: the next round would connect a single one after all.
	autoWant.Store(false)
	vlog("warning", "auto: %s was a chain — ended rather than replaced with one hop (%s)", cs.EntryName, reason)
}

// disconnected connects, when a connection is wanted.
func (s *autoSupervisor) disconnected(r autoRules, gen int64) {
	forced := autoForce.Swap(false)
	if forced {
		autoWant.Store(true)
		s.nextTry = time.Time{}
	}
	if !autoWant.Load() || time.Now().Before(s.nextTry) {
		return
	}
	// Without a network every attempt fails, and the list would be marked
	// failed for it.
	if !networkLooksUp() {
		if !s.offline {
			s.offline = true
			vlog("info", "auto: this computer has no network connection — waiting for it")
			broadcastAuto("no_network", "", "", "")
		}
		return
	}
	if s.offline {
		s.offline = false
		vlog("info", "auto: the network is back")
		broadcastAuto("idle", "", "", "")
		return // and has a round to settle in
	}
	if !forced && testsRun(ofKind(testAuto)) {
		return // the order is being worked out
	}
	cands := autoCandidates(r.pool, "", nil)
	if len(cands) == 0 {
		return // not loaded yet, or none left by the filters
	}
	if !forced {
		if autoTestFirst.Swap(false) || !anyAnswered(cands) && s.testDue(cands) {
			s.test(r, rankModeUsesSpeed(), false)
			return
		}
		if !anyTested(cands) {
			return // PING ALL has the tabs: its figures will do
		}
	}
	if !s.cm.actionMu.TryLock() {
		return
	}
	defer s.cm.actionMu.Unlock()
	if st := s.cm.snap().Status; st == ConnConnected || !autoWant.Load() {
		return
	}
	s.connectBest(r, gen, r.last, "", "auto-connect")
}

// ── the test of the pool ─────────────────────────────────────────────────────

// testDue is whether servers of which none has answered are to be tested now:
// at once when they never were, and again after a minute, two, four … ten.
func (s *autoSupervisor) testDue(cands []autoCand) bool {
	if !anyTested(cands) {
		return time.Since(s.lastTest) > 5*time.Second
	}
	return time.Since(s.lastTest) > s.testPause
}

// test tests the servers in the background — untested, only those without a
// result — unless a test of them is under way. It reports whether it began.
func (s *autoSupervisor) test(r autoRules, speed, untested bool) bool {
	run := beginTest(testAuto, r.pool...)
	if run == nil {
		return false
	}
	if !untested {
		s.lastTest = time.Now()
		s.testPause = min(max(2*s.testPause, time.Minute), 10*time.Minute)
	}
	go func() {
		testServers(run, speed, untested)
		autoKick()
	}()
	return true
}

// followTabs has the servers of a tab tested that has just been chosen: without
// a result they stood behind every tested one, and AUTO never came to them.
func (s *autoSupervisor) followTabs(r autoRules) {
	if s.pool != nil && !slices.Equal(s.pool, r.pool) {
		s.newTabs = true
	}
	s.pool = r.pool
	if s.newTabs && s.test(r, rankModeUsesSpeed(), true) {
		s.newTabs = false
	}
}

// ── moving and connecting ────────────────────────────────────────────────────

// take runs do on the connection cs, unless the user, or anybody else, is at it
// or has already replaced it. why is the end of cs in the session log. It
// reports whether do ran.
func (s *autoSupervisor) take(cs ConnState, why string, do func() bool) bool {
	if !s.cm.actionMu.TryLock() {
		return false
	}
	defer s.cm.actionMu.Unlock()
	if !sessionStillOurs(s.cm, cs.Session) {
		return true // nothing left to do
	}
	// Left here because the teardown happens inside the connect, which only
	// knows that it makes room.
	noteSessionEndReason(why)
	do()
	noteSessionEndReason("") // of a teardown that never came
	return true
}

// stoppedAnswering is why a dead server is left.
const stoppedAnswering = "probe failed"

// move leaves cs for the best of the others. It reports false when it could not
// begin: the user is connecting or disconnecting.
func (s *autoSupervisor) move(cs ConnState, r autoRules, gen int64, how autoLeaving) bool {
	s.callOff()
	return s.take(cs, how.ended, func() bool {
		s.leaving = how
		defer func() { s.leaving = autoLeaving{} }()
		s.health.fails = 0
		s.pauses.add(cs.ConnRaw) // not straight back to it
		if how.reason == stoppedAnswering {
			// Only a dead server is a failure to remember. A slow one works, and
			// something faster exists.
			autoNoteFailure(cs.ConnTab, cs.ConnRaw, "no traffic")
		}
		first := ""
		if how.ready != nil {
			first = how.ready.entries[0].Raw
		}
		if s.connectBest(r, gen, first, cs.ConnRaw, how.reason) {
			// "Switch now" pressed meanwhile asked for just this, and carried out
			// after it would lead back to the server that was left.
			autoForce.Store(false)
			return true
		}
		if sessionStillOurs(s.cm, cs.Session) {
			s.pauses.lift(cs.ConnRaw)
			if cs.NoAnswer {
				s.pauses.clear() // the network rather than each of them (nobody)
			}
			s.stay = time.Now().Add(time.Minute)
			why := "no other server answers"
			if how.only != nil {
				why = "slow but best"
			}
			vlog("info", "auto: staying on %s: %s", cs.EntryName, why)
			broadcastAuto("health", cs.EntryName, cs.ConnRaw, why)
			if how.asked {
				notifyUnseen(notifyNotSwitched(true))
			}
		}
		return false
	})
}

// autoMaxAttempts is how many servers are tried in a row. Those that failed are
// paused, so the next round goes on through the rest of the pool.
const autoMaxAttempts = 8

// autoSweepInFlight is true while connectBest is working through its
// candidates.
//
// It exists for one decision made far from here: a session that fails its
// traffic check is torn down, and in proxy mode a teardown normally takes the
// system proxy with it. Between two candidates that would put the machine on
// its ordinary connection with its own address for a second or two — so while
// the sweep is still going the setting is left pointing at the local port,
// where applications get a refused connection instead of a direct route out.
// The sweep clears it itself once every candidate is spent.
var autoSweepInFlight atomic.Bool

// connectBest tries the servers in their order until one of them carries
// traffic. first goes before the others when it has answered its last test,
// except is left out. A connect or a disconnect by the user since gen ends it:
// theirs is next. The caller holds actionMu.
func (s *autoSupervisor) connectBest(r autoRules, gen int64, first, except, reason string) bool {
	overtaken := func() bool { return userConnGen.Load() != gen }
	cands := autoCandidatesForConnect(r.pool, except, s.pauses.until)
	if len(cands) == 0 || overtaken() {
		s.nextTry = time.Now().Add(autoHealthInterval())
		return false
	}
	if first != "" {
		// Only one that answers: AUTO is to connect to a server that works, not
		// to insist on the last one.
		for i, c := range cands {
			if link.NodeBody(c.raw) == link.NodeBody(first) && (c.rank == 0 || s.leaving.ready != nil) {
				copy(cands[1:i+1], cands[:i])
				cands[0] = c
				break
			}
		}
	}
	autoSweepInFlight.Store(true)
	defer func() {
		autoSweepInFlight.Store(false)
		if s.cm.snap().Status != ConnConnected && !overtaken() {
			s.nextTry = time.Now().Add(autoHealthInterval())
			dropSystemProxy()
		}
	}()
	autoLiveRtt.Store(0) // the last server's
	// The server being left is in use until another has taken over from it.
	stillUp := func() bool { return s.cm.snap().Status == ConnConnected }
	tries := 0
	for i, c := range cands {
		if s.leaving.only != nil && !s.leaving.only[c.raw] && stillUp() {
			continue
		}
		if tries == autoMaxAttempts {
			vlog("warning", "auto: tried %d candidates without success; will retry", tries)
			return false
		}
		tries++
		// Each attempt is a whole connect: switching AUTO off used to be followed
		// by up to eight more of them.
		if !AutoEnabled() {
			vlog("info", "auto: switched off mid-attempt — stopping")
			return false
		}
		name := autoLabel(c.entry)
		broadcastAuto("switching", name, c.raw, reason)
		vlog("info", "auto: trying %s (%s)", name, r.mode)
		clearFailureBlame()
		if s.connect(c, r.mode, gen, reason) {
			s.testPause = 0
			// The pause is over, but not what the next one grows from: a server
			// that comes up and dies twenty seconds later had its record wiped on
			// every attempt, and AUTO returned to it every couple of minutes
			// (forgive).
			s.pauses.lift(c.raw)
			return true
		}
		if overtaken() {
			vlog("info", "auto: the user connects or disconnects — stopping")
			return false
		}
		if !networkLooksUp() {
			vlog("info", "auto: the network is gone — stopping")
			return false // none of them failed
		}
		s.pauses.add(c.raw)
		// On the row as well as in the pauses, which only the supervisor sees —
		// unless the attempt was cut short, or the failure was ours: a session
		// that carried nothing under our own firewall block says nothing about
		// the server.
		if AutoEnabled() && !failureWasOurs() {
			autoNoteFailureOn(c.entry, c.tabID, "did not connect")
		}
		vlog("warning", "auto: %s did not work, trying next", name)
		// Windows goes on releasing an adapter after its removal has returned,
		// and making the next one at once can meet it.
		if r.mode == ModeTUN && i < len(cands)-1 && !stillUp() {
			time.Sleep(1200 * time.Millisecond)
		}
	}
	if stillUp() {
		return false
	}
	// All of them at once is an outage of the network, not of each: the pauses
	// would make the next attempt pass over the best ones.
	s.pauses.clear()
	broadcastAuto("all_down", "", "", "all candidates failed")
	vlog("warning", "auto: all candidates in pool failed")
	return false
}

// connectTo makes one connection and reports whether it carries traffic.
func (s *autoSupervisor) connectTo(c autoCand, mode ConnMode, gen int64, reason string) bool {
	p := s.leaving.ready
	if p != nil && p.entries[0].Raw == c.raw && p.mode == mode {
		p.inPlace, p.stay = true, true
	} else {
		var why string
		if p, why = planConnection([]*ConfigEntry{c.entry}, c.tabID, mode); why != "" {
			refused(c.entry, c.tabID, why)
			return false
		}
		p.inPlace, p.stay, p.keepOpen = s.leaving.works, s.leaving.works, s.leaving.open
		p.ahead, s.leaving.ahead = s.leaving.ahead, false
	}
	before, begun := s.cm.legsNow(), time.Now()
	up := p.connect(gen)
	if mode == ModeTUN && (before == nil || s.cm.legsNow() != before) {
		s.lastTUN = begun
	}
	if !up {
		return false
	}
	autoSession.Store(s.cm.snap().Session)
	name := autoLabel(c.entry)
	broadcastAuto("connected", name, c.raw, reason)
	vlog("info", "auto: connected → %s (%s)", name, reason)
	return true
}
