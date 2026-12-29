package core

import (
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"vair/internal/dpi"
)

// The tests the window starts: of the rows in view, of the rows selected, of
// one row.

// setTableActive aligns the active tab with the displayed table tab so the
// testers/connector (which read activeTabID) operate on the right configs.
func setTableActive() {
	tab := TableTab()
	state.mu.Lock()
	state.activeTab = tab
	state.mu.Unlock()
}

// errNoNetwork is why nothing is tested on a computer that has no network:
// every server would fail, in the table and in its history.
var errNoNetwork = errors.New("this computer has no network connection")

// testsAllowed is why no test may run now; nil when one may. While the
// strategies for the VPN servers are being checked, the engine is on another of
// them every half a minute, or on none: a test would measure that, and the
// table would keep the result as the server's.
func testsAllowed() error {
	if err := dpi.VPNCheckRunning(); err != nil {
		return err
	}
	if !networkSeen() {
		return errNoNetwork
	}
	return nil
}

// networkSeen is networkLooksUp, asked once in two seconds: a test of a long
// list asks before every server.
func networkSeen() bool {
	now := time.Now()
	if now.UnixNano()-lastNetworkSeen.Load() < int64(2*time.Second) {
		return true
	}
	if !networkLooksUp() {
		return false
	}
	lastNetworkSeen.Store(now.UnixNano())
	return true
}

var lastNetworkSeen atomic.Int64

// PingAll, SpeedAll and ExitAll test the configurations in view — without those
// a filter, or the tab's exclude filter, hides — in the order on screen. The
// button of a test under way stops it, and PING ALL and SPEED ALL stop each
// other. Results arrive as entry_update events.
func PingAll(sort, filter string, proto []string) error {
	return testView(testPing, sort, filter, proto)
}

func SpeedAll(sort, filter string, proto []string) error {
	return testView(testSpeed, sort, filter, proto)
}

func ExitAll(sort, filter string, proto []string) error {
	return testView(testExit, sort, filter, proto)
}

func testView(what testKind, sort, filter string, proto []string) error {
	return testList(what, func(tabID string) []*ConfigEntry {
		return loadTestEntries(tabID, Indices(tabID, sort, filter, proto))
	})
}

// PingSelected, SpeedSelected and ExitSelected test the rows selected, as the
// buttons test the view.
//
// The configurations travel with the indices, as for a delete: a refresh of the
// tab's source numbers the rows again, and the test went to whatever rows had
// taken the selected ones' places (resolveRows).
func PingSelected(idxs []int, raws []string) error { return testSelected(testPing, idxs, raws) }

func SpeedSelected(idxs []int, raws []string) error { return testSelected(testSpeed, idxs, raws) }

func ExitSelected(idxs []int, raws []string) error { return testSelected(testExit, idxs, raws) }

func testSelected(what testKind, idxs []int, raws []string) error {
	return testList(what, func(tabID string) []*ConfigEntry {
		return loadTestEntries(tabID, resolveRows(tabID, idxs, raws))
	})
}

// testList starts a test of the rows that pick gives, or stops the one its
// button has started.
func testList(what testKind, pick func(tabID string) []*ConfigEntry) error {
	if stopTests(func(r *testRun) bool { return what.excludes(r.kind) }) {
		return nil
	}
	if err := testsAllowed(); err != nil {
		return err
	}
	setTableActive()
	tabID := activeTabID()
	rows := pick(tabID)
	if len(rows) > 1 {
		rows = slices.DeleteFunc(rows, func(e *ConfigEntry) bool { return isPermanentExit(e.snap().Raw) })
	}
	if len(rows) == 0 {
		return nil
	}
	if run := beginTest(what, tabID); run != nil {
		go run.list(rows, tabID)
	}
	return nil
}

// list tests rows of a tab.
func (r *testRun) list(rows []*ConfigEntry, tabID string) {
	tell := func(what string, payload interface{}) {
		state.broadcast(SSEEvent{Type: "bulk_" + string(r.kind) + what, Payload: payload, Tab: tabID})
	}
	tell("_start", len(rows))
	// The VPN servers' bypass takes the whole run's servers at once, before the
	// first test (dpi.PrepareServers).
	dpi.PrepareServers(rawsOf(rows))
	r.each(len(rows), testWidth(r.kind), func(i int) { r.row(rows[i], tabID, r.kind) }, func(done int) {
		tell("_progress", map[string]interface{}{"done": done, "total": len(rows)})
	})
	store.flushResults()
	r.end() // before the window hears of it: its button starts the next one
	tell("_done", nil)
}

// testWidth is how many servers a test asks at once, as the settings say.
func testWidth(what testKind) int {
	switch what {
	case testSpeed:
		return currentSpeedConcurrency()
	case testExit:
		return currentExitConcurrency()
	}
	return currentPingConcurrency()
}

// loadTestEntries are the rows with these indices, in the order given. They are
// the tab's own rows: a test writes into them.
func loadTestEntries(tabID string, indices []int) []*ConfigEntry {
	state.mu.RLock()
	defer state.mu.RUnlock()
	rows := state.tabEntries[tabID]
	out := make([]*ConfigEntry, 0, len(indices))
	for _, i := range indices {
		if i >= 0 && i < len(rows) {
			out = append(out, rows[i])
		}
	}
	return out
}

// PingOne, SpeedOne and ExitOne are a row's own buttons. They work beside a
// test of the whole list.
func PingOne(idx int, raw string) error { return testARow(testPing, idx, raw) }

func SpeedOne(idx int, raw string) error { return testARow(testSpeed, idx, raw) }

func ExitOne(idx int, raw string) error { return testARow(testExit, idx, raw) }

func testARow(what testKind, idx int, raw string) error {
	if err := testsAllowed(); err != nil {
		return err
	}
	setTableActive()
	tabID := activeTabID()
	e, ok := entryFor(tabID, idx, raw)
	if !ok {
		return nil
	}
	run := beginTest(testOne, tabID)
	go func() {
		defer run.end()
		run.row(e, tabID, what)
	}()
	return nil
}
