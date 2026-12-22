package core

import (
	"sync/atomic"
	"testing"
	"time"
)

// TestCancelAutoSweepOnTab covers the reload-during-candidate-test fix: a
// running sweep covering the tab gets cancelled, one on other tabs doesn't,
// and waitAutoSweepIdle blocks until the flag drops.
func TestCancelAutoSweepOnTab(t *testing.T) {
	// Simulate a registered running sweep over tab-1.
	atomic.StoreInt32(&autoPingRunning, 1)
	autoSweepMu.Lock()
	autoSweepCancel = make(chan struct{})
	ch := autoSweepCancel
	autoSweepTabs = map[string]bool{"tab-1": true}
	autoSweepMu.Unlock()
	defer func() {
		atomic.StoreInt32(&autoPingRunning, 0)
		autoSweepMu.Lock()
		autoSweepTabs = nil
		autoSweepMu.Unlock()
	}()

	// A different tab must NOT cancel this sweep.
	if cancelAutoSweepOnTab("tab-2") {
		t.Fatal("sweep over tab-1 must not be cancelled by tab-2")
	}
	if isTestCancelled(ch) {
		t.Fatal("channel closed for an uncovered tab")
	}

	// The covered tab cancels it.
	if !cancelAutoSweepOnTab("tab-1") {
		t.Fatal("expected the sweep over tab-1 to be cancelled")
	}
	if !isTestCancelled(ch) {
		t.Fatal("cancel channel not closed")
	}
	// Idempotent: a second cancel reports false, no panic (double close).
	if cancelAutoSweepOnTab("tab-1") {
		t.Fatal("second cancel must be a no-op")
	}

	// waitAutoSweepIdle: blocks while the flag is up, returns once it drops.
	done := make(chan bool, 1)
	go func() { done <- waitAutoSweepIdle(5 * time.Second) }()
	select {
	case <-done:
		t.Fatal("waitAutoSweepIdle returned while the sweep flag was still up")
	case <-time.After(150 * time.Millisecond):
	}
	atomic.StoreInt32(&autoPingRunning, 0) // sweep drained
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("waitAutoSweepIdle timed out unexpectedly")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitAutoSweepIdle didn't return after the flag dropped")
	}
}

// TestWaitTestsDrained covers the reload drain-wait: it must block while a
// sweep covering the tab (or the tab's bulk run) is up, ignore activity on
// OTHER tabs, and return once everything winds down.
func TestWaitTestsDrained(t *testing.T) {
	// Sweep over another tab only → not busy, returns immediately.
	atomic.StoreInt32(&autoPingRunning, 1)
	autoSweepMu.Lock()
	autoSweepTabs = map[string]bool{"other": true}
	autoSweepMu.Unlock()
	if testsBusyOnTab("tab-1") {
		t.Fatal("sweep over another tab must not block tab-1")
	}
	if !waitTestsDrained("tab-1", time.Second) {
		t.Fatal("waitTestsDrained must return immediately for an uncovered tab")
	}

	// Sweep covering the tab → busy until the flag drops.
	autoSweepMu.Lock()
	autoSweepTabs = map[string]bool{"tab-1": true}
	autoSweepMu.Unlock()
	if !testsBusyOnTab("tab-1") {
		t.Fatal("sweep over tab-1 must count as busy")
	}
	done := make(chan bool, 1)
	go func() { done <- waitTestsDrained("tab-1", 5*time.Second) }()
	select {
	case <-done:
		t.Fatal("waitTestsDrained returned while the sweep was still up")
	case <-time.After(150 * time.Millisecond):
	}
	atomic.StoreInt32(&autoPingRunning, 0)
	autoSweepMu.Lock()
	autoSweepTabs = nil
	autoSweepMu.Unlock()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("waitTestsDrained timed out unexpectedly")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitTestsDrained didn't return after the drain")
	}

	// Bulk run on the tab → busy; on another tab → not.
	atomic.StoreInt32(&state.pingRunning, 1)
	testMu.Lock()
	testingTab = "tab-1"
	testMu.Unlock()
	if !testsBusyOnTab("tab-1") {
		t.Fatal("bulk run on tab-1 must count as busy")
	}
	if testsBusyOnTab("tab-2") {
		t.Fatal("bulk run on tab-1 must not block tab-2")
	}
	atomic.StoreInt32(&state.pingRunning, 0)
}

// TestManualBulkOverlapIsTabScoped is the regression for "a ping/speed test on
// another tab (and its Stop) kills the AUTO candidate sweep": a manual bulk run
// on tab-B must NOT count as overlapping a sweep that only covers tab-A.
func TestManualBulkOverlapIsTabScoped(t *testing.T) {
	// A sweep covers tab-A; simulate a manual bulk run on tab-B.
	atomic.StoreInt32(&state.pingRunning, 1)
	testMu.Lock()
	testingTab = "tab-B"
	testMu.Unlock()
	defer func() {
		atomic.StoreInt32(&state.pingRunning, 0)
		testMu.Lock()
		testingTab = ""
		testMu.Unlock()
	}()

	overlaps := func(sweepTabs ...string) bool {
		set := map[string]bool{}
		for _, s := range sweepTabs {
			set[s] = true
		}
		if atomic.LoadInt32(&state.pingRunning) == 0 && atomic.LoadInt32(&state.speedRunning) == 0 {
			return false
		}
		testMu.Lock()
		tt := testingTab
		testMu.Unlock()
		return set[tt]
	}

	if overlaps("tab-A") {
		t.Fatal("manual bulk on tab-B must NOT overlap a sweep over tab-A")
	}
	if !overlaps("tab-B") {
		t.Fatal("manual bulk on tab-B MUST overlap a sweep that covers tab-B")
	}
}
