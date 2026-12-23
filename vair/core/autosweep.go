package core

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Tests in the background: AUTO's candidates, and a tab after its refresh.

// autoPingRunning guards autoPingTabs so two background sweeps can't overlap.
var autoPingRunning int32

// The running sweep's cancellation state: RELOAD on a tab the sweep covers
// cancels it (cancelAutoSweepOnTab via cancelTestsOnTab), so a re-reload stops
// the stale test instead of colliding with it — the fresh after-refresh test
// then waits for the drain (waitAutoSweepIdle) and starts cleanly.
var (
	autoSweepMu     sync.Mutex
	autoSweepCancel chan struct{}
	autoSweepTabs   map[string]bool
)

// cancelAutoSweepOnTab cancels the background candidate sweep if it covers
// tabID (or any sweep when tabID is ""). Returns whether a cancel was issued.
func cancelAutoSweepOnTab(tabID string) bool {
	if atomic.LoadInt32(&autoPingRunning) == 0 {
		return false
	}
	autoSweepMu.Lock()
	defer autoSweepMu.Unlock()
	if autoSweepCancel == nil || (tabID != "" && !autoSweepTabs[tabID]) {
		return false
	}
	select {
	case <-autoSweepCancel:
		return false // already cancelled
	default:
		close(autoSweepCancel)
		return true
	}
}

// waitAutoSweepIdle blocks until no background sweep is running (or the timeout
// passes). Used by the after-refresh tests so a freshly-cancelled sweep drains
// before the new one starts — without this the new test's CAS fails and it is
// silently skipped.
func waitAutoSweepIdle(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for atomic.LoadInt32(&autoPingRunning) == 1 {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// AutoSweepProgress is how far AUTO's test of its pool has got. A big pool is
// tested before the first connection, and without a count the panel said
// "waiting" for minutes with nothing to show that it was getting anywhere.
//
// Seq orders the updates. The events that carry them are delivered each on a
// goroutine of its own, so they can arrive out of order — and the last count
// of a sweep, reported from a test goroutine a moment before the sweep's end,
// could land after "finished" and leave the panel showing a full bar that
// never went away. The panel keeps the highest Seq it has seen and drops
// anything older.
type AutoSweepProgress struct {
	Running bool   `json:"running"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Speed   bool   `json:"speed"`
	Seq     uint64 `json:"seq"`
}

var (
	autoSweepMuP sync.Mutex
	autoSweepNow AutoSweepProgress
	autoSweepSeq uint64
)

// AutoSweep is the current state, for a panel opened in the middle of a sweep;
// every change after that arrives as an auto_sweep event.
func AutoSweep() AutoSweepProgress {
	autoSweepMuP.Lock()
	defer autoSweepMuP.Unlock()
	return autoSweepNow
}

func setAutoSweep(p AutoSweepProgress) {
	autoSweepMuP.Lock()
	autoSweepSeq++
	p.Seq = autoSweepSeq
	autoSweepNow = p
	autoSweepMuP.Unlock()
	state.broadcast(SSEEvent{Type: "auto_sweep", Payload: p})
}

// testTabs is the shared background tester: it pings (and, when withSpeed,
// speed-tests) every config across the given tabs, deduped and respecting each
// tab's exclude filter. Results broadcast as entry_update; progress, when the
// caller asks for it, goes to progress(done, total) — once with done=0 when the
// queue is known, then after every config.
// It yields to any user-initiated bulk test and never overlaps another
// background sweep (autoPingRunning guard). keepGoing, when non-nil, is checked
// before each config and stops the sweep early when it returns false — AUTO uses
// it to bail if auto-connect is switched off mid-sweep; the per-tab
// "test after auto-refresh" passes nil (always run to completion).
// It reports whether it ran at all: a sweep that found another one in progress,
// or nothing to test, returns false.
func testTabs(tabIDs []string, withSpeed bool, keepGoing func() bool, progress func(done, total int)) bool {
	// manualBulkOverlaps reports whether a manual PING/SPEED-ALL run is testing
	// one of THIS sweep's tabs. A manual bulk on a DIFFERENT tab must NOT stop the
	// sweep (each probe runs its own isolated engine, so they coexist fine) — the
	// old unconditional check let a ping/speed test on any tab (and its Stop) kill
	// the AUTO candidate sweep on another tab.
	sweepSet := map[string]bool{}
	for _, tid := range tabIDs {
		sweepSet[tid] = true
	}
	manualBulkOverlaps := func() bool {
		if atomic.LoadInt32(&state.pingRunning) == 0 && atomic.LoadInt32(&state.speedRunning) == 0 {
			return false
		}
		testMu.Lock()
		tt := testingTab
		testMu.Unlock()
		return sweepSet[tt]
	}
	if manualBulkOverlaps() || testsAllowed() != nil {
		return false
	}
	if !atomic.CompareAndSwapInt32(&autoPingRunning, 0, 1) {
		return false
	}
	defer atomic.StoreInt32(&autoPingRunning, 0)

	// Register this sweep's cancel channel + tab set (RELOAD on a covered tab
	// closes the channel via cancelAutoSweepOnTab).
	autoSweepMu.Lock()
	autoSweepCancel = make(chan struct{})
	sweepCancel := autoSweepCancel
	autoSweepTabs = map[string]bool{}
	for _, tid := range tabIDs {
		autoSweepTabs[tid] = true
	}
	autoSweepMu.Unlock()
	defer func() {
		autoSweepMu.Lock()
		autoSweepTabs = nil
		autoSweepMu.Unlock()
	}()

	type pingItem struct {
		e   *ConfigEntry
		tab string
	}
	var list []pingItem
	seen := map[string]bool{}
	state.mu.RLock()
	excludeRules := autoTabExcludeRulesLocked(tabIDs)
	for _, tid := range tabIDs {
		rules := excludeRules[tid]
		for _, e := range state.tabEntries[tid] {
			es := e.snap()
			// NB: the currently-connected config is intentionally NOT skipped — it
			// gets re-tested too. Each test spins up its own isolated engine on a
			// separate port (see runPingForEntry/withEngine), so probing the live
			// config doesn't disturb the active tunnel, and the candidate list then
			// shows fresh ping/speed for it like every other config.
			if es.Raw == "" || seen[es.Raw] {
				continue
			}
			// Don't waste test traffic on configs the tab's exclude filter hides.
			if autoEntryExcluded(es, rules) {
				continue
			}
			seen[es.Raw] = true
			list = append(list, pingItem{e: e, tab: tid})
		}
	}
	state.mu.RUnlock()
	if len(list) == 0 {
		return false
	}
	if progress != nil {
		progress(0, len(list))
	}

	// The setting that matches the work actually being done. A speed sweep holds
	// a full download for several seconds per config, which is why its default is
	// 5 and ping's is 10 — running the speed pass at the ping width made AUTO
	// ignore the user's speed setting entirely and measure every config while the
	// link was saturated by nine others.
	conc := currentPingConcurrency()
	if withSpeed {
		conc = currentSpeedConcurrency()
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	// Counted, not assumed: the loop below breaks on a cancel, on a manual bulk
	// taking over, and on AUTO being switched off mid-sweep, and reporting the
	// length of the queue in those cases claims work that never happened.
	var tested int32
	for _, item := range list {
		// Cancelled (a RELOAD on a covered tab) → stop dispatching; the refresh
		// replaced the entries this sweep holds, so testing them is stale work.
		if isTestCancelled(sweepCancel) {
			break
		}
		// Step aside only when a manual bulk test targets a tab THIS sweep covers
		// (same tab → don't double-test / fight over its rows). A manual test on
		// another tab is left to run alongside. And for a check of the VPN servers'
		// strategies, which is no moment to measure a server (testsAllowed).
		if manualBulkOverlaps() || testsAllowed() != nil {
			break
		}
		// Bail early when the caller's predicate says so. For AUTO this fires when
		// auto-connect was turned off mid-sweep — otherwise a stale sweep keeps
		// autoPingRunning=1 to completion, so a quick disable→enable can't start a
		// fresh sweep (the CAS fails) and the supervisor waits on the old one.
		if keepGoing != nil && !keepGoing() {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(ent *ConfigEntry, tab string) {
			defer wg.Done()
			defer func() { <-sem }()
			ent.mu.Lock()
			ent.PingStatus = StatusTestingPing
			if withSpeed {
				ent.SpeedStatus = StatusTestingSpeed
			}
			ent.mu.Unlock()
			state.broadcast(SSEEvent{Type: "entry_update", Payload: entryPayload(ent.snap()), Tab: tab})
			if withSpeed {
				// runSpeedForEntry does ping→speed in one engine session.
				runSpeedForEntry(ent, tab, nil)
				mirrorSpeedResult(tab, ent)
			} else {
				runPingForEntry(ent, nil)
				mirrorPingResult(tab, ent)
			}
			state.broadcast(SSEEvent{Type: "entry_update", Payload: entryPayload(ent.snap()), Tab: tab})
			n := atomic.AddInt32(&tested, 1)
			if progress != nil {
				progress(int(n), len(list))
			}
		}(item.e, item.tab)
	}
	wg.Wait()
	what := "ping"
	if withSpeed {
		what = "ping+speed"
	}
	if n := int(atomic.LoadInt32(&tested)); n < len(list) {
		vlog("info", "refreshed %s for %d of %d config(s) — stopped early", what, n, len(list))
	} else {
		vlog("info", "refreshed %s for %d config(s)", what, n)
	}
	return true
}

// autoTestTabs is the AUTO-supervisor entry point: same as testTabs but bails if
// auto-connect is switched off mid-sweep.
func autoTestTabs(tabIDs []string, withSpeed bool) {
	// done arrives from goroutines finishing in any order; under the lock a
	// count older than the one already shown is dropped, so it only ever moves
	// forward on screen.
	var mu sync.Mutex
	last, total := 0, 0
	ran := testTabs(tabIDs, withSpeed, func() bool {
		settingsMu.RLock()
		on := appSettings.AutoConnect
		settingsMu.RUnlock()
		return on
	}, func(done, n int) {
		mu.Lock()
		defer mu.Unlock()
		if done != 0 && done < last {
			return
		}
		last, total = done, n
		setAutoSweep(AutoSweepProgress{Running: true, Done: done, Total: n, Speed: withSpeed})
	})
	if ran {
		mu.Lock()
		p := AutoSweepProgress{Running: false, Done: last, Total: total, Speed: withSpeed}
		mu.Unlock()
		setAutoSweep(p)
	}
}

// runAfterRefreshTest runs the per-tab "test after auto-refresh" (Tab.
// AutoRefreshTest = "ping" or "speed") if configured. Called only from the
// auto-refresh path (NOT manual RELOAD), independent of AUTO mode. Shares the
// background-test guard, so it skips if AUTO is already testing this cycle.
func runAfterRefreshTest(tabID string) {
	state.mu.RLock()
	var mode string
	for _, t := range state.tabs {
		if t.ID == tabID {
			mode = t.AutoRefreshTest
			break
		}
	}
	state.mu.RUnlock()
	switch mode {
	case "ping", "speed":
		// A just-cancelled sweep (reload during a test) may still be draining its
		// in-flight pings; wait it out so the fresh test actually starts instead
		// of being skipped by the autoPingRunning guard.
		waitAutoSweepIdle(30 * time.Second)
		testTabs([]string{tabID}, mode == "speed", nil, nil)
	}
}

// autoPingTabs is the ping-only entry point (connect ordering). Kept as a thin
// wrapper so existing call sites read clearly.
//
// It does NOT skip the connected config, and an older comment here said it did:
// every test runs its own engine on its own port, so measuring the live one
// disturbs nothing and the list then shows a fresh figure for it like every
// other row.
func autoPingTabs(tabIDs []string) { autoTestTabs(tabIDs, false) }

// autoPingAfterRefresh re-pings a freshly auto-refreshed tab, but only when
// auto-connect is on and the tab is part of the candidate pool. Called right
// after a pool tab's auto-refresh completes (the refresh wipes ping data).
func autoPingAfterRefresh(tabID string) {
	settingsMu.RLock()
	on := appSettings.AutoConnect && appSettings.AutoPingRefresh
	settingsMu.RUnlock()
	// Either speed mode needs fresh Mbps to rank by, so the re-test runs the
	// full ping→speed pass rather than ping alone.
	withSpeed := strings.HasPrefix(autoRankMode(), "speed")
	if !on {
		return
	}
	for _, p := range autoPool() {
		if p == tabID {
			// A just-cancelled sweep (reload during a candidate test) may still be
			// draining; wait so the fresh sweep starts instead of CAS-skipping.
			waitAutoSweepIdle(30 * time.Second)
			// When ranking by speed, run the full ping→speed test so the
			// candidate list has fresh Mbps to rank by — same trigger as ping.
			autoTestTabs([]string{tabID}, withSpeed)
			return
		}
	}
}

// refreshSourcelessTab handles the auto-refresh tick for a user tab that has no
// source URL/file (only pasted configs). There's nothing to re-fetch, but the
// user set a refresh interval, so we honor it by resetting each config's test
// results back to "pending" — exactly what a real reload does to a sourced tab.
// This makes auto-refresh a meaningful feature for sourceless tabs (stale ping/
// speed numbers get cleared on the cadence) independent of the auto-connect
// feature. If the tab is also in the auto-connect pool, autoPingAfterRefresh
// then re-tests it so the cleared rows get fresh data.
func refreshSourcelessTab(tabID string) {
	n := resetTabResultsMem(tabID) // reset ping/speed in memory + SQLite
	loadedSignal(tabID)
	vlog("info", "auto-refresh: reset test results for %d config(s) in sourceless tab", n)
	// If this tab feeds auto-connect, re-test the cleared rows so they're ranked.
	autoPingAfterRefresh(tabID)
}
