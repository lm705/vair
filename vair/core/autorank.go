package core

import (
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"vair/internal/exclude"
	"vair/internal/history"
	"vair/internal/link"
)

// The servers AUTO chooses among, and their order.

type autoCand struct {
	entry *ConfigEntry
	tabID string
	raw   string
	delay int64
	speed float64 // measured download MBps (0 = no valid speed result)
	rank  int     // 0 = ping OK (then by ascending delay), 1 = untested, 2 = ping failed
	// score is what the ordering actually compares, in milliseconds. With
	// stability ranking off it is simply the last measured delay; with it on it
	// is the server's typical delay plus what its jitter and its failures are
	// worth. Kept on the candidate so the sort stays a comparison and the
	// history is consulted once per candidate rather than once per comparison.
	score float64
	// stable marks a candidate whose score came from history rather than from a
	// single measurement — the panel says so, because otherwise picking the
	// slower-looking node reads as a bug.
	stable bool
}

// autoPool returns the candidate tab IDs, defaulting to the main tab.
func autoPool() []string {
	settingsMu.RLock()
	chosen := append([]string(nil), appSettings.AutoTabs...)
	settingsMu.RUnlock()
	// Only tabs that still exist: a deleted tab stayed in the list, and a pool of
	// deleted tabs had nothing in it while the panel said to run a ping.
	// (DeleteTab also takes it out of the setting.)
	var pool []string
	state.mu.RLock()
	for _, id := range chosen {
		for _, t := range state.tabs {
			if t.ID == id {
				pool = append(pool, id)
				break
			}
		}
	}
	state.mu.RUnlock()
	if len(pool) == 0 {
		pool = []string{"main"}
	}
	return pool
}

// autoConnInPool reports whether the server of the connection is among the
// candidates: a tab of the pool holds it — any of them, not only the one it was
// connected from — and that tab's exclude filter does not hide it.
//
// One that has left the tabs altogether still counts as one while the tab it was
// connected from is in the pool: a refresh dropped it from the list, and the
// tunnel works. Moving on that alone would be moving for nothing.
func autoConnInPool(cs ConnState, pool []string) bool {
	if cs.ConnRaw == "" {
		return true
	}
	server := link.NodeBody(cs.ConnRaw)
	state.mu.RLock()
	defer state.mu.RUnlock()
	rules := autoTabExcludeRulesLocked(pool)
	listed := false
	for _, tid := range pool {
		for _, e := range state.tabEntries[tid] {
			if es := e.snap(); link.NodeBody(es.Raw) == server {
				listed = true
				if !autoEntryExcluded(es, rules[tid]) {
					return true
				}
			}
		}
	}
	return !listed && slices.Contains(pool, cs.ConnTab)
}

// autoListed reports whether a tab of the pool holds the server.
func autoListed(pool []string, raw string) bool {
	server := link.NodeBody(raw)
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, tid := range pool {
		for _, e := range state.tabEntries[tid] {
			if link.NodeBody(e.snap().Raw) == server {
				return true
			}
		}
	}
	return false
}

// autoTabExcludeRules returns each pool tab's exclude-filter rules, keyed by
// tab ID. Caller must hold state.mu (R). Used to defensively re-apply the
// per-tab exclude filter when auto-connect picks candidates: the fetch paths
// already drop excluded configs, but if the user edits a tab's exclude rules
// without reloading, the in-memory entries are still the unfiltered set — so
// auto re-checks here rather than offering a config the tab is meant to hide.
func autoTabExcludeRulesLocked(pool []string) map[string][]string {
	inPool := map[string]bool{}
	for _, tid := range pool {
		inPool[tid] = true
	}
	out := map[string][]string{}
	for _, t := range state.tabs {
		if inPool[t.ID] && !t.ExcludeDisabled && len(t.ExcludeFilter) > 0 {
			out[t.ID] = t.ExcludeFilter
		}
	}
	return out
}

// autoEntryExcluded reports whether a config (already snapped) is hidden by its
// tab's exclude rules. rules is the slice for that tab (nil ⇒ never excluded).
func autoEntryExcluded(es EntryData, rules []string) bool {
	if len(rules) == 0 {
		return false
	}
	return exclude.Hides(es.Name, es.Protocol, es.Host, es.Network, es.Security, rules)
}

// unmeasuredScore is where a candidate nothing is known about sorts: behind
// every candidate something is known about, whatever the figure. Larger than any
// delay a probe can return plus the full unreliability penalty, and only used
// when there is no measurement of any kind to put in its place.
const unmeasuredScore = 1e6

// autoCandidates collects the servers of the pool that can be connected to,
// each once. Left out: except (a link; the server is what counts, not what it is
// called), the ones paused after a failure, those neither engine runs, any that its
// tab's exclude filter hides, and what cannot lead to the permanent exit.
// Ordered: ping-OK first (by descending speed when AutoRankBySpeed is on, else
// by ascending score), then untested, then ping-failed.
//
// What the score MEANS depends on the ranking mode (see autoRankMode), but its
// direction never does: smaller is always better, so one comparator serves all
// four. The two speed modes negate their figure into it rather than sorting the
// other way, because a second comparator is a second thing to keep in step.
//
//	delay          the last measured delay
//	speed          the last measured speed, negated
//	history        typical delay, charged for jitter and for failed probes — a
//	               node that answers in 80 ms two tries out of three loses to one
//	               that answers in 100 ms every time, which is the right way round
//	               for anything interactive and the wrong way round for a
//	               leaderboard
//	speed_history  typical speed less its spread, negated: what the server can be
//	               relied on to deliver rather than its best moment. With no speed
//	               figure to go on it falls back to the delay one, which sorts
//	               behind everything that has a speed and keeps the rest in an
//	               order that means something
func autoCandidates(pool []string, except string, paused map[string]time.Time) []autoCand {
	mode := autoRankMode()
	rankBySpeed := mode == rankBySpeedLast
	rankStable := mode == rankByPingHistory
	rankSpeedHistory := mode == rankBySpeedHistory
	now := time.Now()
	type row struct {
		e     *ConfigEntry
		es    EntryData
		tabID string
	}
	// The rows first and the links after: reading ten thousand of them takes a
	// tenth of a second, and nobody else should wait for the tabs that long.
	var rows []row
	seen := map[string]bool{}
	if except != "" {
		seen[link.NodeBody(except)] = true
	}
	state.mu.RLock()
	excludeRules := autoTabExcludeRulesLocked(pool)
	for _, tid := range pool {
		for _, e := range state.tabEntries[tid] {
			es := e.snap()
			server := link.NodeBody(es.Raw)
			if server == "" || seen[server] || autoEntryExcluded(es, excludeRules[tid]) || now.Before(paused[server]) {
				continue
			}
			seen[server] = true
			rows = append(rows, row{e, es, tid})
		}
	}
	state.mu.RUnlock()
	var out []autoCand
	exit := permanentExit()
	for _, r := range rows {
		es := r.es
		if n, err := testableNode(es.Raw); err != nil || !leadsTo(exit, es.Raw, n) {
			continue
		}
		rank := 1
		if es.PingStatus == StatusOK {
			rank = 0
		} else if es.PingStatus == StatusFailed {
			rank = 2
		}
		// A speed result counts while it still describes anything. The
		// history mode has always expired its figure after six hours
		// (SpeedTrusted); the last-measurement mode took whatever was in the
		// row, and rows are persisted — so after a restart it ranked on a
		// number from last Tuesday and called it the fastest server. Same
		// clock for both: the history row is where a measurement's time is
		// recorded, whichever mode reads it.
		spd := 0.0
		if es.SpeedStatus == StatusOK && history.SpeedFresh(link.DedupHash(es.Raw)) {
			spd = es.SpeedMBps
		}
		c := autoCand{entry: r.e, tabID: r.tabID, raw: es.Raw, delay: es.Delay, speed: spd, rank: rank}
		c.score = float64(es.Delay)
		switch {
		case rankStable:
			// One expression for both cases: the history score where there is
			// a history, the raw delay charged for what is unknown about it
			// where there is not.
			hash := link.DedupHash(es.Raw)
			c.score = history.StableScore(hash, es.Delay)
			if st, ok := history.For(hash); ok && st.Trusted() {
				c.stable = true
			}
		case rankSpeedHistory:
			// The speed a server can be relied on, not the best it ever did.
			// Ranked descending, so it is negated into the same "smaller is
			// better" score the comparator already uses — one comparator, one
			// direction, and no second sort to keep in step with the first.
			st, hasSt := history.For(link.DedupHash(es.Raw))
			if hasSt && st.SpeedTrusted() {
				c.score = -st.SpeedScore()
				c.stable = true
			} else if spd > 0 {
				// One or two measurements: the last one is a worse answer to
				// the same question, and better than no answer — but it is not
				// the same KIND of answer, and it used to be compared as if it
				// were. A server measured once has no spread to be charged for,
				// so it entered the order at face value while a server with a
				// record entered it at "average less its spread", and the
				// unmeasured one won on the strength of not being measured.
				// Charged for what is not known about it, the two are at least
				// judged by the same standard.
				c.score = -spd * (1 - history.ThinCharge(st.SpeedSeen))
			} else {
				// No speed figure at all. Every candidate that has one has
				// already sorted ahead — those scores are negative — so this
				// only orders the rest among themselves, and the delay is the
				// only thing measured about them. Scoring them all zero, as
				// this used to, threw that away: after a bulk PING with no
				// speed test anywhere, every row scored the same and the
				// order fell back to where the configs happen to sit in the
				// tab, so a server nobody has ever measured could lead a
				// server with a month of history behind it.
				c.score = history.StableScore(link.DedupHash(es.Raw), es.Delay)
				if c.score <= 0 {
					c.score = unmeasuredScore
				}
			}
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].rank != out[j].rank {
			return out[i].rank < out[j].rank
		}
		if out[i].rank == 0 {
			if rankBySpeed {
				si, sj := out[i].speed, out[j].speed
				// Configs with a real speed result rank ahead of those without,
				// fastest first; ties / no-speed fall back to ping delay.
				if (si > 0) != (sj > 0) {
					return si > 0
				}
				if si > 0 && sj > 0 && si != sj {
					return si > sj
				}
			}
			return out[i].score < out[j].score
		}
		// Candidates with no fresh ping used to be left in whatever order they
		// happened to be in — which is the state EVERY config is in at the first
		// connection after a restart, so history ranking did nothing at the one
		// moment there is nothing else to go on. A server measured forty times
		// last week is a better guess than the row above it. Both history modes:
		// a speed history is as good an answer here as a delay history, and only
		// the delay one used to be consulted.
		byHistory := rankStable || rankSpeedHistory
		if byHistory && out[i].stable && out[j].stable {
			return out[i].score < out[j].score
		}
		if byHistory && out[i].stable != out[j].stable {
			return out[i].stable
		}
		return false
	})
	return out
}

// anyAnswered and anyTested are about the last test of each: whether one of them
// answered, and whether there was one at all. cands are in their order.
func anyAnswered(cands []autoCand) bool { return len(cands) > 0 && cands[0].rank == 0 }

func anyTested(cands []autoCand) bool {
	return len(cands) > 0 && (cands[0].rank != 1 || cands[len(cands)-1].rank != 1)
}

// searchable reports whether a search for another server is to ask these without
// a test of them first. Among many that nothing good is known about, the first
// would do as well as any, and a test finds the better ones. A few are asked by
// the search one and all: with two servers, the other is as a rule the one that
// was silent the last time.
func searchable(cands []autoCand) bool {
	return anyAnswered(cands) || len(cands) <= autoMaxAttempts
}

// autoCandidatesForConnect is the ranked list to actually try, with the
// pauses treated as advice rather than as a lock.
//
// A pause is stamped on a server that just failed and doubles each time, up to
// half an hour. That is right when one server is flapping and wrong when the
// network was down: every candidate failed, every candidate is now paused, and
// AUTO would sit doing nothing for as long as the longest pause — after the
// connection came back. "Switch now" walked the same list, so it became a
// button that did nothing at all.
//
// So when the pauses exclude everything, they are ignored for this attempt and
// the same ranked order is tried anyway. Nothing else changes: the pauses still
// keep a flapping server out of the way while there is anything else to pick.
func autoCandidatesForConnect(pool []string, except string, paused map[string]time.Time) []autoCand {
	cands := autoCandidates(pool, except, paused)
	if len(cands) > 0 || len(paused) == 0 {
		return cands
	}
	if cands = autoCandidates(pool, except, nil); len(cands) > 0 {
		vlog("info", "auto: every candidate is cooling down — trying them anyway")
	}
	return cands
}

// autoPauses are the servers left alone for a while after a failure, by server
// (link.NodeBody): 30 seconds, and twice as long each time after, up to half an
// hour.
type autoPauses struct {
	until map[string]time.Time
	last  map[string]time.Duration // the length the next one grows from
}

func (p *autoPauses) add(raw string) {
	server := link.NodeBody(raw)
	if p.until == nil {
		p.until, p.last = map[string]time.Time{}, map[string]time.Duration{}
	}
	p.last[server] = min(max(2*p.last[server], 30*time.Second), 30*time.Minute)
	p.until[server] = time.Now().Add(p.last[server])
	p.publish()
}

// lift ends a server's pause; forgive also lets the next one start small again.
func (p *autoPauses) lift(raw string) {
	delete(p.until, link.NodeBody(raw))
	p.publish()
}

func (p *autoPauses) forgive(raw string) { delete(p.last, link.NodeBody(raw)) }

func (p *autoPauses) clear() {
	*p = autoPauses{}
	p.publish()
}

// The pauses, copied out for the panel: the maps are the supervisor's own, and
// the panel's list showed a server at the top that AUTO would not touch for
// another twenty minutes.
var autoPausesView atomic.Value // map[string]time.Time

func (p *autoPauses) publish() {
	view := make(map[string]time.Time, len(p.until))
	for server, until := range p.until {
		if time.Now().Before(until) {
			view[server] = until
		}
	}
	autoPausesView.Store(view)
}

// pauseLeft is how long a server is still paused for, or zero.
func pauseLeft(raw string) time.Duration {
	view, _ := autoPausesView.Load().(map[string]time.Time)
	return max(time.Until(view[link.NodeBody(raw)]), 0)
}

// autoFasterCandidates are the configs of the candidate pool meaningfully faster
// than the currently-connected one, by the active ranking
// metric (ping delay, or download speed when AutoRankBySpeed). It gates the
// over-budget (slow-but-alive) failover so we never downgrade to a worse
// config — a dead probe bypasses this entirely. None when the current
// config's own metric is unknown (can't prove an improvement → stay put), and
// compares like-for-like (clean best-of-3 ping vs ping, speed vs speed) so a
// spiky single live probe can't make a slower candidate look faster.
func autoFasterCandidates(pool []string, cs ConnState, paused map[string]time.Time) (faster []autoCand) {
	mode := autoRankMode()
	bySpeed := strings.HasPrefix(mode, "speed")
	byHistory := mode == rankByPingHistory || mode == rankBySpeedHistory
	var curDelay int64 = -1
	var curSpeed float64 = -1
	if e, _, ok := memEntryByRaw(cs.ConnTab, cs.ConnRaw); ok {
		es := e.snap()
		curDelay = es.Delay
		if es.SpeedStatus == StatusOK {
			curSpeed = es.SpeedMBps
		}
	}
	// For the ping comparison, use the CURRENT LIVE latency (the live probe RTT
	// that just tripped the budget), not the config's stale clean list-ping.
	// They differ a lot: list-ping is a best-of-3 on a fresh test engine (e.g.
	// 90ms), while the live probe reflects the loaded tunnel right now (e.g.
	// 243ms). Comparing candidates against the stale 90ms made AUTO conclude "no
	// faster candidate" even when a 150ms candidate is clearly better than the
	// 243ms we're actually getting — the exact case where Switch now (which has
	// no such guard) does switch. Prefer the live RTT; fall back to list-ping.
	liveMs := autoLiveRtt.Load()
	if liveMs > 0 {
		curDelay = liveMs
	}
	// Unknown current metric ⇒ fall back to the one that IS known rather than
	// refuse to answer.
	//
	// A speed mode with no speed measurement for the connected config used to
	// return false here, and the whole latency budget went with it: the probe
	// said 900 ms, the guard said "nothing better exists", and AUTO sat on it
	// until something else re-measured the pool. The delay comparison is a
	// coarser answer to the same question and it is available — the live probe
	// just produced it.
	if bySpeed && curSpeed <= 0 {
		if curDelay <= 0 {
			return nil // neither figure known: nothing to prove an improvement against
		}
		bySpeed, byHistory = false, false
	}
	if !bySpeed && curDelay <= 0 {
		return nil
	}
	// In a history mode the same margin is applied to the history score, not to
	// the last measurement: ranking by what a server has done over time and then
	// deciding whether to move by what it did once is two different questions
	// answered about the same switch, and the second one undoes the first.
	var curScore float64
	if byHistory {
		if st, ok := history.For(link.DedupHash(cs.ConnRaw)); ok {
			switch {
			case mode == rankByPingHistory && st.Trusted():
				curScore = st.DelayScore()
			case mode == rankBySpeedHistory && st.SpeedTrusted():
				curScore = -st.SpeedScore()
			}
		}
		if curScore == 0 {
			byHistory = false // nothing to compare against; fall back to the raw figures
		}
	}
	for _, c := range autoCandidates(pool, cs.ConnRaw, paused) {
		es := c.entry.snap()
		if es.PingStatus != StatusOK {
			continue
		}
		// A candidate with no history of its own is judged on what it does have.
		//
		// Requiring c.stable here meant a candidate measured twice could not win,
		// however good it looked — so a slow-but-alive connection with nothing but
		// freshly-added candidates around it never moved, and the setting the user
		// asked for ("rank on history") quietly became "never switch". The
		// comparison degrades one step instead: history against history where both
		// have it, last measurement against the live figure where they do not.
		byHist := byHistory && c.stable
		switch {
		case byHist && mode == rankBySpeedHistory:
			// Both scores are negated speeds, so "enough better" is the same
			// percentage margin the last-measurement mode uses.
			if -c.score > -curScore*autoSwitchSpeedFactor() {
				faster = append(faster, c)
			}
		case byHist:
			if c.score < curScore-float64(autoSwitchToleranceMs()) {
				faster = append(faster, c)
			}
		case bySpeed:
			if c.speed > 0 && c.speed > curSpeed*autoSwitchSpeedFactor() { // enough faster to be worth the switch
				faster = append(faster, c)
			}
		default:
			if es.Delay > 0 && es.Delay < curDelay-autoSwitchToleranceMs() { // enough lower than the live latency
				faster = append(faster, c)
			}
		}
	}
	return faster
}
