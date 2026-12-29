package core

import (
	"slices"
	"sync"
	"time"

	"vair/internal/dpi"
	"vair/internal/link"
)

// Tests in the background: the servers AUTO chooses among, and a tab after its
// refresh.

// AutoSweepProgress is how far AUTO's test of its servers has got. A long list
// is tested before the first connection, and without a count the panel said
// "waiting" for minutes with nothing to show that it was getting anywhere.
//
// Seq orders the updates: the events that carry them can arrive out of order,
// and a last count landing after "finished" left a full bar on the panel for
// good. The panel drops what is older than it has seen.
type AutoSweepProgress struct {
	Running bool   `json:"running"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Speed   bool   `json:"speed"`
	Seq     uint64 `json:"seq"`
}

var autoSweep struct {
	sync.Mutex
	now AutoSweepProgress
}

// AutoSweep is the current state, for a panel opened in the middle of a test;
// every change after that arrives as an auto_sweep event.
func AutoSweep() AutoSweepProgress {
	autoSweep.Lock()
	defer autoSweep.Unlock()
	return autoSweep.now
}

// setAutoSweep makes p the state, unless it counts back: the servers of one
// test end in any order.
func setAutoSweep(p AutoSweepProgress) {
	autoSweep.Lock()
	if now := autoSweep.now; p.Running && now.Running && p.Done != 0 && p.Done < now.Done {
		autoSweep.Unlock()
		return
	}
	p.Seq = autoSweep.now.Seq + 1
	autoSweep.now = p
	autoSweep.Unlock()
	state.broadcast(SSEEvent{Type: "auto_sweep", Payload: p})
}

// testServers tests the servers of the run's tabs, each once and without those a
// tab's exclude filter hides, and ends the run. untested leaves out the servers
// that have a result.
//
// The server of the connection that is up is one of them. The test has an
// engine and a port of its own and does not touch the connection, and the list
// then has a fresh figure for that server too.
func testServers(run *testRun, speed, untested bool) {
	defer run.end()
	if testsAllowed() != nil || run.kind == testAuto && !AutoEnabled() { // switched off while this one waited
		return
	}
	type row struct {
		e   *ConfigEntry
		tab string
	}
	var rows []row
	var raws []string
	seen := map[string]bool{}
	exit := link.NodeBody(permanentExit()) // isPermanentExit
	state.mu.RLock()
	rules := autoTabExcludeRulesLocked(run.tabs)
	for _, id := range run.tabs {
		for _, e := range state.tabEntries[id] {
			es := e.snap()
			key := link.NodeBody(es.Raw)
			if key == "" || seen[key] || autoEntryExcluded(es, rules[id]) || key == exit {
				continue
			}
			if untested && es.PingStatus != StatusPending && !(speed && es.PingStatus == StatusOK && es.SpeedStatus == StatusPending) {
				continue
			}
			seen[key] = true
			rows, raws = append(rows, row{e, id}), append(raws, es.Raw)
		}
	}
	state.mu.RUnlock()
	if len(rows) == 0 {
		return
	}
	what := testPing
	if speed {
		// The width goes with the work: a speed test holds a full download for
		// several seconds, and at the ping's width it measured every server while
		// nine others had the line full.
		what = testSpeed
	}
	tell := func(running bool, done int) {
		if run.kind == testAuto {
			setAutoSweep(AutoSweepProgress{Running: running, Done: done, Total: len(rows), Speed: speed})
		}
	}
	tell(true, 0)
	dpi.PrepareServers(raws)
	n := run.each(len(rows), testWidth(what), func(i int) { run.row(rows[i].e, rows[i].tab, what) }, func(done int) { tell(true, done) })
	tell(false, n)
	store.flushResults()
	if run.stopped() {
		vlog("info", "background %s test: stopped after %d of %d server(s)", what, n, len(rows))
	} else {
		vlog("info", "background %s test: %d server(s)", what, n)
	}
}

// testAfterRefresh tests a tab whose list has just been loaded anew, which
// leaves it without results: for AUTO, when it chooses among the tab's servers
// (AutoPingRefresh), and because the tab asks for a test after its own refresh
// (Tab.AutoRefreshTest) — not after a RELOAD: scheduled tells the two apart.
//
// For AUTO it is every server without a result, in all of its tabs: a RELOAD
// stops the test that is under way, and that one may have been about others
// too. What AUTO's test has measured the tab's own does not measure again; the
// list used to be tested twice in a row.
func testAfterRefresh(tabID string, scheduled bool) {
	own := ""
	if scheduled {
		own = TabDetail(tabID).AutoRefreshTest
	}
	if autoTestsAfterRefresh(tabID) {
		if run := awaitTest(testTurn, testAuto, autoPool()...); run != nil {
			testServers(run, own == "speed" || rankModeUsesSpeed(), true)
		}
	}
	if own == "ping" || own == "speed" {
		if run := awaitTest(testTurn, testFresh, tabID); run != nil {
			testServers(run, own == "speed", true)
		}
	}
}

// testTurn is how long the test after a refresh waits for its turn: a PING ALL
// of a long list takes minutes. It used to be left out, and the tab without
// results.
const testTurn = 10 * time.Minute

// autoTestsAfterRefresh is whether AUTO wants the tab's servers tested when its
// list is loaded anew.
func autoTestsAfterRefresh(tabID string) bool {
	settingsMu.RLock()
	on := appSettings.AutoConnect && appSettings.AutoPingRefresh
	settingsMu.RUnlock()
	return on && slices.Contains(autoPool(), tabID)
}

// refreshSourcelessTab is the scheduled refresh of a tab that has no source,
// only pasted configurations. There is nothing to load, but the user set an
// interval: the results are cleared, as loading would have done, and the tab is
// tested again if it, or AUTO, asks for that.
func refreshSourcelessTab(tabID string, scheduled bool) {
	n := resetTabResultsMem(tabID)
	loadedSignal(tabID)
	vlog("info", "refresh: cleared the results of %d configuration(s) in a tab without a source", n)
	testAfterRefresh(tabID, scheduled)
}
