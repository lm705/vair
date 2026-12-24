package core

import (
	"fmt"
	"strings"
	"testing"
)

// withScratchTab gives a test an empty tab of its own, the active one, and puts
// the world back afterwards. Asked for twice, it gives two.
func withScratchTab(t *testing.T, id string) {
	t.Helper()
	state.mu.Lock()
	savedTabs := append([]Tab(nil), state.tabs...)
	savedEntries := state.tabEntries[id]
	savedActive := state.activeTab
	state.tabs = []Tab{{ID: "main", IsMain: true}, {ID: id, Name: "Scratch"}}
	for _, other := range savedTabs {
		if other.Name == "Scratch" && other.ID != id {
			state.tabs = append(state.tabs, other)
		}
	}
	state.tabEntries[id] = nil
	state.activeTab = id
	state.mu.Unlock()
	memInvalidate(id)
	t.Cleanup(func() {
		state.mu.Lock()
		state.tabs = savedTabs
		state.tabEntries[id] = savedEntries
		state.activeTab = savedActive
		state.mu.Unlock()
		memInvalidate(id)
	})
}

func configLines(names ...string) string {
	var b strings.Builder
	for i, n := range names {
		fmt.Fprintf(&b, "vless://11111111-1111-1111-1111-11111111111%d@10.0.0.%d:443?type=tcp&security=none#%s\n",
			i%10, i+1, n)
	}
	return b.String()
}

func indicesOf(tabID string) []int {
	state.mu.RLock()
	defer state.mu.RUnlock()
	out := make([]int, 0, len(state.tabEntries[tabID]))
	for _, e := range state.tabEntries[tabID] {
		out = append(out, e.Index)
	}
	return out
}

// An index identifies a config: the table sends it back to connect, to test, to
// delete, and every row patch is addressed by it. Handing a new config an index
// another row already owns is therefore not an off-by-one — it connects to the
// wrong server.
//
// That is what deleting some rows and pasting new ones did. A delete leaves the
// survivors their indices, so the count is no longer one past the highest, and
// the paste numbered from the count: delete two of five and paste two, and the
// new pair landed on the indices of the two that were still there.
func TestPastedConfigsNeverReuseAnIndexAfterADelete(t *testing.T) {
	const tab = "idx-test"
	withScratchTab(t, tab)

	if n := PasteChunk(tab, configLines("AAA", "BBB", "CCC", "DDD", "EEE")); n != 5 {
		t.Fatalf("first paste added %d configs, want 5", n)
	}
	// Delete the two in the middle — the shape a filtered select-all makes.
	DeleteEntries([]int{1, 2}, nil)
	if got := indicesOf(tab); len(got) != 3 {
		t.Fatalf("after the delete: %v, want three survivors", got)
	}

	if n := PasteChunk(tab, configLines("NEW1", "NEW2")); n != 2 {
		t.Fatalf("second paste added %d configs, want 2", n)
	}

	seen := map[int]string{}
	state.mu.RLock()
	for _, e := range state.tabEntries[tab] {
		if prev, dup := seen[e.Index]; dup {
			state.mu.RUnlock()
			t.Fatalf("index %d belongs to %q and to %q at once", e.Index, prev, e.Name)
		}
		seen[e.Index] = e.Name
	}
	state.mu.RUnlock()

	// And the lookup every caller uses answers with the row that owns the index.
	for idx, name := range seen {
		e, ok := memEntry(tab, idx)
		if !ok {
			t.Errorf("index %d resolves to nothing, but %q has it", idx, name)
			continue
		}
		if got := e.snap().Name; got != name {
			t.Errorf("index %d resolves to %q, want %q", idx, got, name)
		}
	}
}

// The form adds one config at a time and numbered it the same way, so it had the
// same hole.
func TestAConfigAddedByHandNeverReusesAnIndex(t *testing.T) {
	const tab = "idx-form-test"
	withScratchTab(t, tab)

	PasteChunk(tab, configLines("AAA", "BBB", "CCC"))
	DeleteEntries([]int{0, 1}, nil)
	if n := addBuiltConfig(tab, "vless://22222222-2222-2222-2222-222222222222@10.0.0.9:443?type=tcp&security=none#FORM"); n != 1 {
		t.Fatal("the form config was not added")
	}
	got := indicesOf(tab)
	if len(got) != 2 || got[0] == got[1] {
		t.Fatalf("indices %v — the added config took one that was in use", got)
	}
}
