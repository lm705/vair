package core

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// The tests under way: which there are, over which tabs, and how they are
// stopped.

// testKind is what a test is: what it measures, or who it runs for.
type testKind string

const (
	testPing  testKind = "ping"  // PING ALL, or the rows selected
	testSpeed testKind = "speed" // SPEED ALL
	testExit  testKind = "exit"  // IP ALL
	testOne   testKind = "one"   // a row's own button
	testAuto  testKind = "auto"  // in the background: the servers AUTO chooses among
	testFresh testKind = "fresh" // in the background: a tab after its refresh
	testSites testKind = "sites" // the service check
)

func (k testKind) background() bool { return k == testAuto || k == testFresh }

// excludes is whether two tests may not run at once. PING ALL and SPEED ALL
// write the same columns, the background ones take turns, and of the rest there
// is one at a time; a row's button works beside all of them.
func (k testKind) excludes(o testKind) bool {
	switch k {
	case testOne:
		return false
	case testPing, testSpeed:
		return o == testPing || o == testSpeed
	case testAuto, testFresh:
		return o.background()
	}
	return o == k
}

// testRun is a test under way.
type testRun struct {
	kind testKind
	tabs []string // whose rows it writes to
	ctx  context.Context
	stop context.CancelFunc
}

func (r *testRun) stopped() bool        { return r.ctx.Err() != nil }
func (r *testRun) on(tabID string) bool { return slices.Contains(r.tabs, tabID) }

var testRuns = struct {
	sync.Mutex
	list  []*testRun
	ended chan struct{} // closed, and made anew, when a test has ended
}{ended: make(chan struct{})}

// beginTest puts a test on the list, nil when another stands in its way. PING
// ALL and SPEED ALL take their tab from a test in the background, which does not
// start on a tab they are on. The caller ends the test (end).
func beginTest(kind testKind, tabs ...string) *testRun {
	testRuns.Lock()
	defer testRuns.Unlock()
	columns := func(k testKind) bool { return k == testPing || k == testSpeed }
	for _, o := range testRuns.list {
		if kind.excludes(o.kind) || kind.background() && columns(o.kind) && slices.ContainsFunc(tabs, o.on) {
			return nil
		}
	}
	if columns(kind) {
		for _, o := range testRuns.list {
			if o.kind.background() && slices.ContainsFunc(tabs, o.on) {
				o.stop()
			}
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	r := &testRun{kind: kind, tabs: tabs, ctx: ctx, stop: stop}
	testRuns.list = append(testRuns.list, r)
	return r
}

// awaitTest is beginTest that waits, for at most limit, until what stands in the
// way has ended.
func awaitTest(limit time.Duration, kind testKind, tabs ...string) *testRun {
	for late := time.After(limit); ; {
		testRuns.Lock()
		ended := testRuns.ended // before the attempt: an end in between is not missed
		testRuns.Unlock()
		if r := beginTest(kind, tabs...); r != nil {
			return r
		}
		select {
		case <-ended:
		case <-late:
			return nil
		}
	}
}

// end takes the test off the list. Nothing of it runs any more by then.
func (r *testRun) end() {
	r.stop()
	testRuns.Lock()
	defer testRuns.Unlock()
	testRuns.list = slices.DeleteFunc(testRuns.list, func(o *testRun) bool { return o == r })
	close(testRuns.ended)
	testRuns.ended = make(chan struct{})
}

// each calls test for 0 … n-1, width of them at a time and begun in that order
// (the one on screen), and after for every one that has ended, with how many
// have. A stopped run begins no more of them and waits for those under way. It
// returns how many were seen through.
func (r *testRun) each(n, width int, test func(i int), after func(done int)) int {
	slots := make(chan struct{}, max(width, 1))
	var wg sync.WaitGroup
	var done atomic.Int32
	for i := range n {
		select {
		case slots <- struct{}{}:
		case <-r.ctx.Done():
		}
		// Asked again each time: the network can go, and a check of the VPN
		// servers' strategies can begin, in the middle of a long list.
		if err := testsAllowed(); err != nil && !r.stopped() {
			vlog("info", "the test stops: %v", err)
			r.stop()
		}
		if r.stopped() {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			test(i)
			if d := done.Add(1); !r.stopped() && after != nil {
				after(int(d))
			}
		}()
	}
	wg.Wait()
	return int(done.Load())
}

// ── asking and stopping ──────────────────────────────────────────────────────

func ofKind(kinds ...testKind) func(*testRun) bool {
	return func(r *testRun) bool { return slices.Contains(kinds, r.kind) }
}

func overTab(tabID string) func(*testRun) bool {
	return func(r *testRun) bool { return r.on(tabID) }
}

// testsRun reports whether a test that which picks is under way, until its last
// server is through with.
func testsRun(which func(*testRun) bool) bool {
	testRuns.Lock()
	defer testRuns.Unlock()
	return slices.ContainsFunc(testRuns.list, which)
}

// stopTests stops the tests that which picks, and reports whether there were
// any. They end on their own time (waitTests).
func stopTests(which func(*testRun) bool) bool {
	testRuns.Lock()
	defer testRuns.Unlock()
	any := false
	for _, r := range testRuns.list {
		if which(r) {
			r.stop()
			any = true
		}
	}
	return any
}

// waitTests waits until no test that which picks is under way. It reports false
// when one still is after timeout.
func waitTests(timeout time.Duration, which func(*testRun) bool) bool {
	late := time.After(timeout)
	for {
		testRuns.Lock()
		busy, ended := slices.ContainsFunc(testRuns.list, which), testRuns.ended
		testRuns.Unlock()
		if !busy {
			return true
		}
		select {
		case <-ended:
		case <-late:
			return false
		}
	}
}
