package core

import (
	"reflect"
	"sync/atomic"
	"testing"
)

func namesOf(tabID string) []string {
	state.mu.RLock()
	defer state.mu.RUnlock()
	out := make([]string, 0, len(state.tabEntries[tabID]))
	for _, e := range state.tabEntries[tabID] {
		out = append(out, e.snap().Name)
	}
	return out
}

// A move keeps the moved rows in their own order, puts them before the row they
// were dropped on, and renumbers the tab so that an index is a position again —
// which is what memEntry's positional lookup and the ORDER BY idx load expect.
func TestMoveEntriesReordersAndRenumbers(t *testing.T) {
	const tab = "move-test"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("A", "B", "C", "D", "E"))

	got := MoveEntries(tab, []int{4, 3}, 1, false)
	if want := []int{1, 2}; !reflect.DeepEqual(got, want) {
		t.Fatalf("new indices %v, want %v", got, want)
	}
	if want := []string{"A", "D", "E", "B", "C"}; !reflect.DeepEqual(namesOf(tab), want) {
		t.Fatalf("order %v, want %v", namesOf(tab), want)
	}
	if want := []int{0, 1, 2, 3, 4}; !reflect.DeepEqual(indicesOf(tab), want) {
		t.Fatalf("indices %v, want %v", indicesOf(tab), want)
	}
	for i, name := range namesOf(tab) {
		if e, ok := memEntry(tab, i); !ok || e.snap().Name != name {
			t.Fatalf("index %d does not resolve to %q", i, name)
		}
	}

	MoveEntries(tab, []int{0}, MoveToEnd, false)
	if want := []string{"D", "E", "B", "C", "A"}; !reflect.DeepEqual(namesOf(tab), want) {
		t.Fatalf("to the end: %v, want %v", namesOf(tab), want)
	}
	MoveEntries(tab, []int{3}, MoveToStart, false)
	if want := []string{"C", "D", "E", "B", "A"}; !reflect.DeepEqual(namesOf(tab), want) {
		t.Fatalf("to the start: %v, want %v", namesOf(tab), want)
	}
	// "after" the last row: B (index 3) goes below A (index 4).
	MoveEntries(tab, []int{3}, 4, true)
	if want := []string{"C", "D", "E", "A", "B"}; !reflect.DeepEqual(namesOf(tab), want) {
		t.Fatalf("after the last: %v, want %v", namesOf(tab), want)
	}
}

func TestMoveEntriesRefusesWhatIsNotAMove(t *testing.T) {
	const tab = "move-noop-test"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("A", "B", "C"))

	if got := MoveEntries(tab, []int{1}, 1, false); got != nil {
		t.Errorf("dropped on itself: moved to %v", got)
	}
	if got := MoveEntries(tab, []int{0}, 1, false); got != nil {
		t.Errorf("already just before its target: moved to %v", got)
	}
	if got := MoveEntries("main", []int{0}, MoveToEnd, false); got != nil {
		t.Errorf("Sources was reordered: %v", got)
	}
	if want := []string{"A", "B", "C"}; !reflect.DeepEqual(namesOf(tab), want) {
		t.Fatalf("order changed to %v", namesOf(tab))
	}
}

// AUTO's sweep of a tab works on the tab's own entries, so it does not stand in
// the way of a move — with AUTO on, a candidate tab is being tested much of the
// time. A PING ALL of the tab does, since it hands results back by index.
func TestMoveEntriesDuringASweepButNotDuringABulkRun(t *testing.T) {
	const tab = "move-busy-test"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("A", "B", "C"))

	atomic.StoreInt32(&autoPingRunning, 1)
	autoSweepMu.Lock()
	autoSweepTabs = map[string]bool{tab: true}
	autoSweepMu.Unlock()
	t.Cleanup(func() {
		atomic.StoreInt32(&autoPingRunning, 0)
		autoSweepMu.Lock()
		autoSweepTabs = nil
		autoSweepMu.Unlock()
	})
	if got := MoveEntries(tab, []int{2}, MoveToStart, false); got == nil {
		t.Fatal("refused during AUTO's sweep")
	}

	atomic.StoreInt32(&state.pingRunning, 1)
	testMu.Lock()
	prev := testingTab
	testingTab = tab
	testMu.Unlock()
	t.Cleanup(func() {
		atomic.StoreInt32(&state.pingRunning, 0)
		testMu.Lock()
		testingTab = prev
		testMu.Unlock()
	})
	if got := MoveEntries(tab, []int{0}, MoveToEnd, false); got != nil {
		t.Fatalf("moved during PING ALL of the tab: %v", got)
	}
}

// An order computed from the entries before an invalidation must not become the
// cached answer after it: that is how a move made during AUTO's sweep went on
// showing the old order until another tab was opened.
func TestAnOrderReadBeforeAnInvalidationIsNotCached(t *testing.T) {
	const tab = "cache-gen-test"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("A", "B"))

	memCacheMu.Lock()
	gen := memCacheGen
	memCacheMu.Unlock()
	state.mu.RLock()
	stale := append([]*ConfigEntry(nil), state.tabEntries[tab]...)
	state.mu.RUnlock()

	memInvalidate(tab) // the change lands while the order is being computed
	memCacheStore(gen, tab, "sig", stale)

	memCacheMu.Lock()
	cached := memCacheOrd
	memCacheMu.Unlock()
	if cached != nil {
		t.Fatal("an order from before the invalidation was cached")
	}
}
