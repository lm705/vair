package core

import (
	"strings"
	"testing"
	"time"
	"vair/internal/history"
	"vair/internal/link"
)

// setResult puts a finished measurement on a row, the way a test run would.
func setResult(t *testing.T, tab string, idx int, delayMs int64, mbps float64) *ConfigEntry {
	t.Helper()
	e, ok := memEntry(tab, idx)
	if !ok {
		t.Fatalf("no row %d", idx)
	}
	e.mu.Lock()
	e.PingStatus, e.Delay = StatusOK, delayMs
	if mbps > 0 {
		e.SpeedStatus, e.SpeedMBps = StatusOK, mbps
	}
	e.mu.Unlock()
	return e
}

// A speed measurement describes the evening it was taken in. The history mode
// has always expired one after six hours; the row's own last measurement is
// persisted, so without the same clock a restart ranked on a number from days
// ago and called it the fastest server.
func TestAnOldSpeedResultStopsCountingAsSpeed(t *testing.T) {
	const tab = "speed-age-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	PasteChunk(tab, configLines("AAA"))
	e := setResult(t, tab, 0, 100, 40)
	hash := link.DedupHash(e.snap().Raw)

	history.RecordSpeed(hash, 40)
	if !history.SpeedFresh(hash) {
		t.Fatal("a measurement taken just now is not fresh")
	}
	cands := autoCandidates([]string{tab}, "", nil)
	if len(cands) != 1 || cands[0].speed != 40 {
		t.Fatalf("candidate = %+v, want the fresh speed", cands[0])
	}

	// Age it past the window the history mode uses.
	s, _ := history.For(hash)
	s.SpeedAt = time.Now().Add(-history.SpeedMaxAge - time.Minute)
	history.PutForTest(hash, s)

	if history.SpeedFresh(hash) {
		t.Error("a measurement older than the window is still counted as fresh")
	}
	cands = autoCandidates([]string{tab}, "", nil)
	if len(cands) != 1 || cands[0].speed != 0 {
		t.Errorf("candidate = %+v, want the stale speed ignored", cands[0])
	}
}

// The switch guard answers "is anything meaningfully better than what we have".
// It used to answer "no" whenever the metric it prefers was missing — and the
// latency budget went with it: the probe said 900 ms, the guard said nothing
// better exists, and AUTO sat there.
func TestTheSwitchGuardFallsBackInsteadOfRefusing(t *testing.T) {
	const tab = "switch-guard-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	PasteChunk(tab, configLines("SLOW", "FAST"))
	slow := setResult(t, tab, 0, 900, 0) // connected, no speed ever measured
	setResult(t, tab, 1, 90, 0)          // candidate, clearly faster, no speed either

	cs := ConnState{Status: ConnConnected, ConnTab: tab, ConnRaw: slow.snap().Raw}
	autoLiveRtt.Store(900)
	t.Cleanup(func() { autoLiveRtt.Store(0) })

	for _, mode := range []string{rankBySpeedLast, rankBySpeedHistory, rankByPingHistory, rankByDelay} {
		t.Run(mode, func(t *testing.T) {
			withRankMode(t, mode)
			if len(autoFasterCandidates([]string{tab}, cs, nil)) == 0 {
				t.Errorf("a 90 ms candidate did not count as better than a 900 ms link")
			}
		})
	}
}

// The other direction still holds: nothing meaningfully better means stay put.
func TestTheSwitchGuardStillRefusesAnEqualCandidate(t *testing.T) {
	const tab = "switch-guard-equal-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	PasteChunk(tab, configLines("ONE", "TWO"))
	cur := setResult(t, tab, 0, 100, 0)
	setResult(t, tab, 1, 95, 0) // inside the 20 ms tolerance

	cs := ConnState{Status: ConnConnected, ConnTab: tab, ConnRaw: cur.snap().Raw}
	autoLiveRtt.Store(100)
	t.Cleanup(func() { autoLiveRtt.Store(0) })

	withRankMode(t, rankByDelay)
	if len(autoFasterCandidates([]string{tab}, cs, nil)) > 0 {
		t.Error("a 5 ms improvement was treated as worth a switch")
	}
}

func withRankMode(t *testing.T, mode string) {
	t.Helper()
	settingsMu.Lock()
	prev := appSettings.AutoRankMode
	appSettings.AutoRankMode = mode
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.AutoRankMode = prev
		settingsMu.Unlock()
	})
}

// A pause is stamped on a config that just failed and doubles each time, up to
// half an hour. When the network itself was down every candidate collects one,
// and AUTO would then sit out the longest of them after the connection came
// back — with "Switch now" doing nothing at all, since it walks the same list.
func TestCooldownsDoNotLockOutTheWholePool(t *testing.T) {
	const tab = "cooldown-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	PasteChunk(tab, configLines("ONE", "TWO"))
	one := setResult(t, tab, 0, 100, 0)
	two := setResult(t, tab, 1, 120, 0)

	// One paused, the other free: the pause does its job.
	cooldown := map[string]time.Time{link.NodeBody(one.snap().Raw): time.Now().Add(10 * time.Minute)}
	cands := autoCandidatesForConnect([]string{tab}, "", cooldown)
	if len(cands) != 1 || cands[0].raw != two.snap().Raw {
		t.Fatalf("candidates = %d, want only the one that is not paused", len(cands))
	}

	// Both paused: try them anyway, in the same ranked order.
	cooldown[link.NodeBody(two.snap().Raw)] = time.Now().Add(30 * time.Minute)
	cands = autoCandidatesForConnect([]string{tab}, "", cooldown)
	if len(cands) != 2 {
		t.Fatalf("candidates = %d, want both tried rather than nothing", len(cands))
	}
	if cands[0].raw != one.snap().Raw {
		t.Errorf("order = %q first, want the faster one", cands[0].raw)
	}

	// An empty pool is still empty — the fallback invents nothing.
	if got := autoCandidatesForConnect([]string{"no-such-tab"}, "", cooldown); len(got) != 0 {
		t.Errorf("candidates from an empty pool = %d", len(got))
	}
}

// A chain is a route the user built by hand — through this country, then that
// one. AUTO picks one config out of a pool and has nothing to rebuild a chain
// from, so replacing it would hand back a single hop: still "connected", and
// quietly weaker than what was asked for.
func TestTheChainWordingSaysWhatHappened(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings.Language
	appSettings.Language = "en"
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.Language = prev
		settingsMu.Unlock()
	})

	msg := notifyChainGone("RO → FI", false)
	if !strings.Contains(msg, "chain") || !strings.Contains(msg, "RO → FI") {
		t.Errorf("message = %q, want it to name the chain and what it was", msg)
	}
	if !strings.Contains(msg, "does not rebuild") {
		t.Errorf("message = %q, want it to say why nothing took its place", msg)
	}
	if blocked := notifyChainGone("RO → FI", true); !strings.Contains(blocked, "blocked") {
		t.Errorf("blocked message = %q, want the kill-switch state in it", blocked)
	}
}

// The panel's list is the supervisor's list, and it has to say what the
// supervisor knows: which rows are being skipped after a failure, and which
// ones the history put where they are. Without the first, the top of the list
// could be a config AUTO will not touch for another twenty minutes.
func TestThePanelSeesTheCooldownsAndTheHistoryFlag(t *testing.T) {
	const tab = "panel-view-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	(&autoPauses{}).publish()
	t.Cleanup(func() { (&autoPauses{}).publish() })

	PasteChunk(tab, configLines("ONE", "TWO"))
	one := setResult(t, tab, 0, 100, 0)
	setResult(t, tab, 1, 120, 0)
	withAutoPool(t, tab)

	// Three checks make a history, which is what the "steady" modes rank on.
	hash := link.DedupHash(one.snap().Raw)
	history.RecordPing(hash, 100, true)
	history.RecordPing(hash, 105, true)
	history.RecordPing(hash, 95, true)
	withRankMode(t, rankByPingHistory)

	pauses := autoPauses{until: map[string]time.Time{link.NodeBody(one.snap().Raw): time.Now().Add(9 * time.Minute)}}
	pauses.publish()

	rows := AutoCandidates()
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want the whole pool", len(rows))
	}
	var seenPause, seenStable bool
	for _, r := range rows {
		if r.Raw == one.snap().Raw {
			seenStable = r.Stable
			seenPause = r.CooldownSec > 60
		}
	}
	if !seenPause {
		t.Error("a config AUTO is skipping is shown with nothing to say so")
	}
	if !seenStable {
		t.Error("a row ranked on its history does not say it was")
	}
}

func withAutoPool(t *testing.T, tabs ...string) {
	t.Helper()
	settingsMu.Lock()
	prev := appSettings.AutoTabs
	appSettings.AutoTabs = tabs
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.AutoTabs = prev
		settingsMu.Unlock()
	})
}

// "Speed, steady" with nothing to say about speed. A bulk PING measures delays
// and no speeds at all, and every candidate then scored zero: the sort was
// stable, so the order became the order the configs sit in the tab, and a server
// nobody had ever measured could lead one with a month of history behind it.
func TestSpeedSteadyKeepsTheDelayWhenNoSpeedIsKnown(t *testing.T) {
	const tab = "speed-steady-fallback-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	withRankMode(t, rankBySpeedHistory)

	// Tab order is the reverse of the merit order: the untouched row is first.
	PasteChunk(tab, configLines("NEW", "SLOW", "QUICK"))
	newOne := setResult(t, tab, 0, 0, 0) // answered nothing, never measured
	newOne.mu.Lock()
	newOne.PingStatus = StatusOK // in the top group, but with no figure on it
	newOne.mu.Unlock()
	slow := setResult(t, tab, 1, 400, 0)
	quick := setResult(t, tab, 2, 60, 0)
	for i := 0; i < history.MinSamples; i++ {
		history.RecordPing(link.DedupHash(slow.snap().Raw), 400, true)
		history.RecordPing(link.DedupHash(quick.snap().Raw), 60, true)
	}

	cands := autoCandidates([]string{tab}, "", nil)
	if len(cands) != 3 {
		t.Fatalf("candidates = %d, want 3", len(cands))
	}
	if cands[0].raw != quick.snap().Raw {
		t.Errorf("first pick = %q, want the 60 ms server", cands[0].entry.snap().Name)
	}
	if cands[2].raw != newOne.snap().Raw {
		t.Errorf("last = %q, want the server nothing is known about", cands[2].entry.snap().Name)
	}

	// A real speed figure still outranks any delay, however good the delay is.
	setResult(t, tab, 1, 400, 12)
	history.RecordSpeed(link.DedupHash(slow.snap().Raw), 12)
	cands = autoCandidates([]string{tab}, "", nil)
	if cands[0].raw != slow.snap().Raw {
		t.Errorf("first pick = %q, want the one with a measured speed", cands[0].entry.snap().Name)
	}
}

// One lucky speed test used to outrank a server with a record. The measured
// server is compared on "average less its spread"; the once-measured one had no
// spread to charge, so it entered the same order at face value — and the top of
// the AUTO list filled up with configurations nothing was known about.
func TestOneSpeedTestDoesNotOutrankARecordOfTheSameSpeed(t *testing.T) {
	const tab = "thin-speed-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	withRankMode(t, rankBySpeedHistory)

	PasteChunk(tab, configLines("ONCE", "KNOWN"))
	once := setResult(t, tab, 0, 90, 12)
	known := setResult(t, tab, 1, 90, 12)
	history.RecordSpeed(link.DedupHash(once.snap().Raw), 12)
	for i := 0; i < history.MinSamples; i++ {
		history.RecordSpeed(link.DedupHash(known.snap().Raw), 12) // steady, no spread to speak of
	}

	cands := autoCandidates([]string{tab}, "", nil)
	if len(cands) != 2 {
		t.Fatalf("candidates = %d, want 2", len(cands))
	}
	if cands[0].raw != known.snap().Raw {
		t.Errorf("first pick = %q, want the one with a record behind the same speed",
			cands[0].entry.snap().Name)
	}
	// But a single measurement far above everything still wins: the charge is a
	// discount, not a demotion.
	setResult(t, tab, 0, 90, 40)
	history.RecordSpeed(link.DedupHash(once.snap().Raw), 40)
	if cands = autoCandidates([]string{tab}, "", nil); cands[0].raw != once.snap().Raw {
		t.Errorf("first pick = %q, want the much faster server even with two measurements",
			cands[0].entry.snap().Name)
	}
}
