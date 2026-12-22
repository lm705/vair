package core

import "testing"

// A paste goes to the tab the window shows, even when the program has not heard
// of the click on that tab yet; Sources and a tab that is gone take none.
func TestPasteTarget(t *testing.T) {
	state.mu.Lock()
	tabs, active, entries := state.tabs, state.activeTab, state.entries
	state.tabs = []Tab{{ID: "main", IsMain: true}, {ID: "t1", Name: "Tab 1"}, {ID: "t2", Name: "Tab 2"}}
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		state.tabs, state.activeTab, state.entries = tabs, active, entries
		state.mu.Unlock()
	}()
	for _, c := range []struct{ active, shown, want string }{
		{"t1", "t1", "t1"},
		{"t1", "t2", "t2"},
		{"main", "t2", "t2"},
		{"main", "main", "t1"},
		{"t2", "gone", "t1"},
	} {
		state.mu.Lock()
		state.activeTab = c.active
		state.mu.Unlock()
		if got := PasteTarget(c.shown); got != c.want || ActiveTab() != c.want {
			t.Errorf("active %s, shown %s: the paste goes to %s with %s active, want %s", c.active, c.shown, got, ActiveTab(), c.want)
		}
	}
}
