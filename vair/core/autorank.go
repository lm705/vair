package core

import (
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"vair/internal/enginecfg"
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

// autoPoolHasEntries reports whether any pool tab currently has configs loaded.
func autoPoolHasEntries(pool []string) bool {
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, tid := range pool {
		if len(state.tabEntries[tid]) > 0 {
			return true
		}
	}
	return false
}

// autoPoolHasPingData reports whether at least one pool config has a finished
// ping result (OK or Failed). autoPingTabs pings the whole pool in one
// synchronous sweep, so "any tested" reliably means "the sweep ran"; a fresh
// fetch resets entries to Pending, flipping this back to false so the
// supervisor re-pings before its next connect.
func autoPoolHasPingData(pool []string) bool {
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, tid := range pool {
		for _, e := range state.tabEntries[tid] {
			st := e.snap().PingStatus
			if st == StatusOK || st == StatusFailed {
				return true
			}
		}
	}
	return false
}

// autoConnInPool reports whether the currently-connected config belongs to the
// selected candidate pool. Match is by raw URL within a pool tab (not just
// ConnTab) so the same config living in multiple tabs still counts. Used to
// honor a pool change made from the panel while already connected.
func autoConnInPool(cs ConnState, pool []string) bool {
	if cs.ConnRaw == "" {
		return true // nothing to evaluate — don't force a switch
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	// The connected config counts as a candidate where a pool tab holds it and
	// that tab's exclude filter does not hide it — the same test autoCandidates
	// applies. Checking only the tab left AUTO on a server the user had just
	// filtered out of the pool, for as long as that server kept working.
	rules := autoTabExcludeRulesLocked(pool)
	found := false
	for _, tid := range pool {
		for _, e := range state.tabEntries[tid] {
			es := e.snap()
			if es.Raw != cs.ConnRaw {
				continue
			}
			found = true
			if !autoEntryExcluded(es, rules[tid]) {
				return true
			}
		}
	}
	if found {
		return false // present, but hidden everywhere it is
	}
	// Not in any pool tab's list at all. A refresh can rewrite the raw of the
	// very config still connected (a renamed #fragment); its tab being in the
	// pool is then the best evidence left, and a switch on that alone would be
	// a switch for nothing.
	for _, tid := range pool {
		if tid == cs.ConnTab {
			return true
		}
	}
	return false
}

// autoConnRawPresent reports whether the connected config's raw URL still exists
// among the pool tabs' current entries. After a list refresh a previously-
// connected config can vanish from the pool while the tunnel stays up; in that
// case the over-budget guard must not insist on finding something "faster than
// the current config" (there's no in-list metric for a config that's gone) — it
// should just switch to the fastest available. Differs from autoConnInPool,
// which is satisfied as soon as the connection's TAB is in the pool, regardless
// of whether the specific config is still listed.
func autoConnRawPresent(pool []string, raw string) bool {
	if raw == "" {
		return false
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, tid := range pool {
		for _, e := range state.tabEntries[tid] {
			if e.snap().Raw == raw {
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
func autoEntryExcluded(es ConfigEntry, rules []string) bool {
	if len(rules) == 0 {
		return false
	}
	return shouldSkip(es.Name, es.Protocol, es.Host, es.Network, es.Security, rules)
}

// unmeasuredScore is where a candidate nothing is known about sorts: behind
// every candidate something is known about, whatever the figure. Larger than any
// delay a probe can return plus the full unreliability penalty, and only used
// when there is no measurement of any kind to put in its place.
const unmeasuredScore = 1e6

// autoCandidates collects connectable configs from the pool, skipping the
// excluded raw, configs still in cooldown, unsupported/unparseable ones, and
// any config hidden by its tab's exclude filter.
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
func autoCandidates(pool []string, excludeRaw string, cooldown map[string]time.Time) []autoCand {
	mode := autoRankMode()
	rankBySpeed := mode == rankBySpeedLast
	rankStable := mode == rankByPingHistory
	rankSpeedHistory := mode == rankBySpeedHistory
	now := time.Now()
	seen := map[string]bool{}
	var out []autoCand
	state.mu.RLock()
	excludeRules := autoTabExcludeRulesLocked(pool)
	for _, tid := range pool {
		rules := excludeRules[tid]
		for _, e := range state.tabEntries[tid] {
			es := e.snap()
			if es.Raw == "" || es.Raw == excludeRaw || seen[es.Raw] {
				continue
			}
			if autoEntryExcluded(es, rules) {
				continue
			}
			if t, ok := cooldown[es.Raw]; ok && now.Before(t) {
				continue
			}
			n, err := link.ParseNode(es.Raw)
			if err != nil || enginecfg.UnsupportedReason(n) != "" {
				continue
			}
			seen[es.Raw] = true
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
			if es.SpeedStatus == StatusOK && history.SpeedFresh(hashBody(es.Raw)) {
				spd = es.SpeedMBps
			}
			c := autoCand{entry: e, tabID: tid, raw: es.Raw, delay: es.Delay, speed: spd, rank: rank}
			c.score = float64(es.Delay)
			switch {
			case rankStable:
				// One expression for both cases: the history score where there is
				// a history, the raw delay charged for what is unknown about it
				// where there is not.
				hash := hashBody(es.Raw)
				c.score = history.StableScore(hash, es.Delay)
				if st, ok := history.For(hash); ok && st.Trusted() {
					c.stable = true
				}
			case rankSpeedHistory:
				// The speed a server can be relied on, not the best it ever did.
				// Ranked descending, so it is negated into the same "smaller is
				// better" score the comparator already uses — one comparator, one
				// direction, and no second sort to keep in step with the first.
				st, hasSt := history.For(hashBody(es.Raw))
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
					c.score = history.StableScore(hashBody(es.Raw), es.Delay)
					if c.score <= 0 {
						c.score = unmeasuredScore
					}
				}
			}
			out = append(out, c)
		}
	}
	state.mu.RUnlock()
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

// autoBumpCooldown puts a raw on an exponential cooldown so a flapping config
// drops out of the candidate list for a while (30s, doubling, capped 30 min).
func autoBumpCooldown(raw string, cooldown map[string]time.Time, backoff map[string]time.Duration) {
	const base = 30 * time.Second
	const max = 30 * time.Minute
	d := backoff[raw]
	if d == 0 {
		d = base
	} else {
		d *= 2
		if d > max {
			d = max
		}
	}
	backoff[raw] = d
	cooldown[raw] = time.Now().Add(d)
	publishCooldowns(cooldown)
}

// The supervisor's pauses, copied out for the panel.
//
// The map itself belongs to the supervisor goroutine and is not shared — which
// is why the panel could not see it, and why its candidate list showed a config
// at the top that AUTO would not touch for another twenty minutes. A copy taken
// where the map changes costs nothing and lets the list say so.
var autoCooldownView atomic.Value // map[string]time.Time

func publishCooldowns(cooldown map[string]time.Time) {
	cp := make(map[string]time.Time, len(cooldown))
	now := time.Now()
	for raw, until := range cooldown {
		if until.After(now) {
			cp[raw] = until
		}
	}
	autoCooldownView.Store(cp)
}

// cooldownLeft is how long a config is still paused for, or zero.
func cooldownLeft(raw string) time.Duration {
	m, _ := autoCooldownView.Load().(map[string]time.Time)
	if m == nil {
		return 0
	}
	if until, ok := m[raw]; ok {
		if d := time.Until(until); d > 0 {
			return d
		}
	}
	return 0
}

// autoHasFasterCandidate reports whether the candidate pool holds a config
// meaningfully faster than the currently-connected one, by the active ranking
// metric (ping delay, or download speed when AutoRankBySpeed). It gates the
// over-budget (slow-but-alive) failover so we never downgrade to a worse
// config — a dead probe bypasses this entirely. Returns false when the current
// config's own metric is unknown (can't prove an improvement → stay put), and
// compares like-for-like (clean best-of-3 ping vs ping, speed vs speed) so a
// spiky single live probe can't make a slower candidate look faster.
func autoHasFasterCandidate(pool []string, cs ConnState, cooldown map[string]time.Time) bool {
	mode := autoRankMode()
	bySpeed := strings.HasPrefix(mode, "speed")
	byHistory := mode == rankByPingHistory || mode == rankBySpeedHistory
	var curDelay int64 = -1
	var curSpeed float64 = -1
	state.mu.RLock()
	for _, tid := range pool {
		for _, e := range state.tabEntries[tid] {
			es := e.snap()
			if es.Raw == cs.ConnRaw {
				curDelay = es.Delay
				if es.SpeedStatus == StatusOK {
					curSpeed = es.SpeedMBps
				}
			}
		}
	}
	state.mu.RUnlock()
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
			return false // neither figure known: nothing to prove an improvement against
		}
		bySpeed, byHistory = false, false
	}
	if !bySpeed && curDelay <= 0 {
		return false
	}
	// In a history mode the same margin is applied to the history score, not to
	// the last measurement: ranking by what a server has done over time and then
	// deciding whether to move by what it did once is two different questions
	// answered about the same switch, and the second one undoes the first.
	var curScore float64
	if byHistory {
		if st, ok := history.For(hashBody(cs.ConnRaw)); ok {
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
	for _, c := range autoCandidates(pool, cs.ConnRaw, cooldown) {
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
				return true
			}
		case byHist:
			if c.score < curScore-float64(autoSwitchToleranceMs()) {
				return true
			}
		case bySpeed:
			if c.speed > 0 && c.speed > curSpeed*autoSwitchSpeedFactor() { // enough faster to be worth the switch
				return true
			}
		default:
			if es.Delay > 0 && es.Delay < curDelay-autoSwitchToleranceMs() { // enough lower than the live latency
				return true
			}
		}
	}
	return false
}
