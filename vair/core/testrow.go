package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"vair/internal/enginecfg"
	"vair/internal/history"
	"vair/internal/link"
	"vair/internal/netprobe"
)

// The test of one row: its server measured, and what the row shows of it.

// rowTest is a test of a row under way.
//
// A row's button works while PING ALL is on its way to the row, so two tests of
// the same columns can meet on it. The later one takes the row, and what the
// earlier one finds is dropped: a row never shows the halves of two tests.
type rowTest struct {
	run  *testRun
	e    *ConfigEntry
	tab  string
	what testKind  // testPing, testSpeed (with the ping before it) or testExit
	was  EntryData // the row before the test
	// Under e.mu.
	finished bool // there is a result
	asked    bool // and it is about the server: an engine ran, and asked it
}

// row tests a row and leaves a result on it whatever happens. A test that was
// stopped is no result: the row shows what it did before, and nothing is
// written down.
func (r *testRun) row(e *ConfigEntry, tabID string, what testKind) {
	t := &rowTest{run: r, e: e, tab: tabID, what: what}
	t.begin()
	defer t.end()
	// A fault inside a test ends that test, not the program: this runs on a
	// goroutine of its own, where a panic takes the whole process, and the
	// connection, with it.
	defer func() {
		if p := recover(); p != nil {
			vlog("error", "%s test of %s: stopped on an internal error: %v", what, t.was.Name, p)
			t.fail("internal error", false)
		}
	}()
	n, err := testableNode(t.was.Raw)
	if err != nil {
		t.fail(err.Error(), false)
		return
	}
	switch what {
	case testExit:
		err = t.exit(n)
	case testSpeed:
		err = t.speed(n)
	default:
		err = t.ping(n)
	}
	if err != nil {
		why := err.Error()
		if what != testExit {
			why = netprobe.Short(why)
		}
		t.fail(why, !errors.As(err, new(engineFault)))
	}
}

// testableNode is a link's server, or why it cannot be tested.
func testableNode(raw string) (*link.Node, error) {
	n, err := link.ParseNode(raw)
	if err != nil {
		return nil, err
	}
	if why := enginecfg.UnsupportedReason(n); why != "" {
		return nil, errors.New(why)
	}
	return n, nil
}

// ── what the row shows ───────────────────────────────────────────────────────

// testOf is where an entry keeps the test that writes these columns now.
func (e *ConfigEntry) testOf(what testKind) **rowTest {
	if what == testExit {
		return &e.exitTest
	}
	return &e.delayTest
}

// begin takes the row and empties the columns the test is about to fill. Left
// in place, the previous figures were ranked beside the fresh ones while a run
// went on, which read as a random order.
func (t *rowTest) begin() {
	e := t.e
	e.mu.Lock()
	slot := e.testOf(t.what)
	if *slot != nil && !(*slot).finished {
		(*slot).giveBack()
	}
	*slot, t.was = t, e.EntryData
	switch t.what {
	case testExit:
		e.ExitStatus, e.ExitErr = StatusTestingExit, ""
	case testSpeed:
		e.SpeedStatus, e.SpeedMBps, e.SpeedLive, e.SpeedErr = StatusPending, 0, 0, ""
		fallthrough
	default:
		e.PingStatus, e.Delay, e.PingErr = StatusTestingPing, -1, ""
	}
	e.mu.Unlock()
	t.show()
}

// giveBack puts back what the row showed before the test. Caller holds e.mu.
func (t *rowTest) giveBack() {
	e, was := t.e, &t.was
	switch t.what {
	case testExit:
		e.ExitStatus, e.ExitErr = was.ExitStatus, was.ExitErr
	case testSpeed:
		e.SpeedStatus, e.SpeedMBps, e.SpeedLive, e.SpeedErr = was.SpeedStatus, was.SpeedMBps, 0, was.SpeedErr
		fallthrough
	default:
		e.PingStatus, e.Delay, e.PingErr = was.PingStatus, was.Delay, was.PingErr
	}
}

// set changes the row, while it is this test's and the test is not stopped.
func (t *rowTest) set(change func(e *ConfigEntry)) {
	t.e.mu.Lock()
	mine := *t.e.testOf(t.what) == t && !t.run.stopped()
	if mine {
		change(t.e)
	}
	t.e.mu.Unlock()
	if mine {
		t.show()
	}
}

// show sends the row to the window, if it is still in the tab.
func (t *rowTest) show() {
	row := t.e.snap()
	state.mu.RLock()
	rows := state.tabEntries[t.tab]
	there := row.Index < len(rows) && rows[row.Index] == t.e
	state.mu.RUnlock()
	if there {
		state.broadcast(SSEEvent{Type: "entry_update", Payload: entryPayload(row), Tab: t.tab})
	}
}

// finish is set with the result. One that says the server failed counts only
// while this computer has a network: without one every server fails, and the
// test stops instead.
func (t *rowTest) finish(ok, asked bool, change func(e *ConfigEntry)) {
	if !ok && asked && !t.run.stopped() && !networkLooksUp() {
		vlog("info", "the test stops: %v", errNoNetwork)
		t.run.stop()
	}
	t.set(func(e *ConfigEntry) {
		change(e)
		t.finished, t.asked = true, asked
	})
}

// fail ends the test without a measurement.
func (t *rowTest) fail(why string, asked bool) {
	t.finish(false, asked, func(e *ConfigEntry) {
		if t.what == testExit {
			// The whole message is kept — the row shows its last part, the
			// title all of it — cut only where a tooltip would be unreasonable.
			if len(why) > 300 {
				why = why[:300] + "…"
			}
			e.ExitStatus, e.ExitErr = StatusFailed, why
			e.ExitIP, e.ExitCC, e.ExitCountry, e.ExitCity, e.ExitISP = "", "", "", "", ""
			return
		}
		if e.PingStatus == StatusTestingPing {
			e.PingStatus, e.Delay, e.PingErr = StatusFailed, -1, why
		}
		if t.what == testSpeed {
			e.SpeedStatus, e.SpeedMBps, e.SpeedLive, e.SpeedErr = StatusFailed, 0, 0, why
		}
	})
}

// end lets the row go: with its result, which is written down, or as it was.
func (t *rowTest) end() {
	e := t.e
	e.mu.Lock()
	slot := e.testOf(t.what)
	mine := *slot == t
	if mine {
		*slot = nil
		if !t.finished {
			t.giveBack()
		}
	}
	finished, asked := t.finished, t.asked
	e.mu.Unlock()
	if !mine {
		return // a later test of the row, or a reset of the tab
	}
	if !finished {
		t.show()
		return
	}
	t.log()
	if t.what != testExit {
		recordResult(t.tab, e, t.what, asked)
	}
}

// recordResult writes a finished ping or speed test down: the row to the
// database, in a batch, and the measurement to the server's history when the
// server was asked at all.
func recordResult(tabID string, e *ConfigEntry, what testKind, asked bool) {
	store.queueResult(tabID, e)
	if !asked {
		return
	}
	r := e.snap()
	hash := link.DedupHash(r.Raw)
	history.RecordPing(hash, r.Delay, r.PingStatus == StatusOK)
	// Only a successful measurement: a failed speed test is usually the test
	// file's server refusing, not the VPN server being slow (history.RecordSpeed).
	if what == testSpeed && r.SpeedStatus == StatusOK {
		history.RecordSpeed(hash, r.SpeedMBps)
	}
}

// log says the result in the log, when the tests are logged (LogTests).
func (t *rowTest) log() {
	r := t.e.snap()
	if t.what == testExit {
		if r.ExitStatus == StatusOK {
			tlog("exit ip: %s — %s %s", r.Name, r.ExitCC, r.ExitIP)
		} else {
			tlog("exit ip failed: %s — %s", r.Name, r.ExitErr)
		}
		return
	}
	said := fmt.Sprintf("ping failed (%s)", r.PingErr)
	if r.PingStatus == StatusOK {
		said = fmt.Sprintf("ping %dms", r.Delay)
	}
	if t.what == testSpeed {
		switch {
		case r.SpeedStatus == StatusOK:
			said += fmt.Sprintf(", speed %.2f MB/s", r.SpeedMBps)
		case r.SpeedStatus == StatusFailed:
			said += fmt.Sprintf(", speed failed (%s)", r.SpeedErr)
		case r.PingStatus == StatusOK:
			said += fmt.Sprintf(", no speed: the test file answered %s", r.SpeedErr)
		default:
			said += ", speed skipped"
		}
	}
	tlog("%s — %s", r.Name, said)
}

// ── the measurements ─────────────────────────────────────────────────────────

// throughServer is withEngine, but for the program's own tests.
var throughServer = withEngine

func (t *rowTest) ping(n *link.Node) error {
	return throughServer(t.run.ctx, n, pingTestBudget(), func(ctx context.Context, tr *http.Transport) error {
		delay, err := measurePing(ctx, tr)
		t.finish(err == nil, true, func(e *ConfigEntry) { e.pinged(delay, err) })
		return nil
	})
}

// speed measures the ping first, also when the row has one: conditions change,
// and it brings the tunnel up before the download is timed.
func (t *rowTest) speed(n *link.Node) error {
	return throughServer(t.run.ctx, n, speedTestBudget(), func(ctx context.Context, tr *http.Transport) error {
		delay, err := measurePing(ctx, tr)
		if err != nil {
			t.finish(false, true, func(e *ConfigEntry) {
				e.pinged(-1, err)
				e.SpeedStatus, e.SpeedErr = StatusSkipped, "ping failed"
			})
			return nil
		}
		t.set(func(e *ConfigEntry) {
			e.pinged(delay, nil)
			e.SpeedStatus = StatusTestingSpeed
		})
		mbps, err := measureSpeed(ctx, tr, func(live float64) {
			t.set(func(e *ConfigEntry) { e.SpeedLive = live })
		})
		refused := testFileStatus(err) != 0
		t.finish(err == nil || refused, true, func(e *ConfigEntry) {
			e.SpeedLive, e.SpeedMBps, e.SpeedErr = 0, 0, ""
			switch {
			case err == nil:
				e.SpeedStatus, e.SpeedMBps = StatusOK, mbps
			case refused: // the configuration answered, the test file's server refused
				e.SpeedStatus, e.SpeedErr = StatusSkipped, err.Error()
			default:
				e.SpeedStatus, e.SpeedErr = StatusFailed, netprobe.Short(err.Error())
			}
		})
		return nil
	})
}

// exit asks the check IP service through the server: the address and country
// its traffic leaves from. The service sees the server's address, never this
// computer's.
func (t *rowTest) exit(n *link.Node) error {
	return throughServer(t.run.ctx, n, exitTestBudget(), func(ctx context.Context, tr *http.Transport) error {
		info := fetchExit(ctx, tr)
		if info.Error != "" {
			t.fail(info.Error, true)
			return nil
		}
		t.finish(true, true, func(e *ConfigEntry) {
			e.ExitStatus, e.ExitErr = StatusOK, ""
			e.ExitIP, e.ExitCC, e.ExitCountry = info.IP, info.CountryCode, info.Country
			e.ExitCity, e.ExitISP = info.City, info.ISP
		})
		return nil
	})
}

// pinged puts a ping on the row. Caller holds e.mu.
func (e *ConfigEntry) pinged(delay int64, err error) {
	if err != nil {
		e.PingStatus, e.Delay, e.PingErr = StatusFailed, -1, cleanPingErr(err)
		return
	}
	e.PingStatus, e.Delay, e.PingErr = StatusOK, delay, ""
}

func cleanPingErr(err error) string {
	s := err.Error()
	if strings.Contains(s, "context deadline") || strings.Contains(s, "timeout") {
		return "timeout"
	}
	return netprobe.Short(s)
}
