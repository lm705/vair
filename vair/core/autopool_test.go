package core

import "testing"

// A config hidden by its tab's exclude filter is not a candidate, and the one
// AUTO is connected to is no exception: filtering it out while connected has
// to move AUTO off it, the way deselecting its tab does.
func TestAnExcludedConnectionIsOutsideThePool(t *testing.T) {
	const id = "tab-pool-test"
	withScratchTab(t, id)
	keep := entryOf(EntryData{Raw: "socks5://10.0.2.2:18101#farm-1", Name: "farm-1", Protocol: "socks"})
	hide := entryOf(EntryData{Raw: "socks5://10.0.2.2:18100#farm-0", Name: "farm-0", Protocol: "socks"})
	state.mu.Lock()
	state.tabEntries[id] = []*ConfigEntry{hide, keep}
	state.tabs[1].ExcludeFilter = []string{"farm-0"}
	state.mu.Unlock()
	pool := []string{id}

	if autoConnInPool(ConnState{ConnRaw: hide.Raw, ConnTab: id}, pool) {
		t.Error("a config its tab's exclude filter hides counted as a candidate")
	}
	if !autoConnInPool(ConnState{ConnRaw: keep.Raw, ConnTab: id}, pool) {
		t.Error("a visible config in a pool tab did not count as a candidate")
	}

	// The filter switched off: the hidden one is a candidate again.
	state.mu.Lock()
	state.tabs[1].ExcludeDisabled = true
	state.mu.Unlock()
	if !autoConnInPool(ConnState{ConnRaw: hide.Raw, ConnTab: id}, pool) {
		t.Error("with the exclude filter off the config still counted as hidden")
	}

	// A refresh rewrote the connected raw: its tab in the pool is still enough.
	if !autoConnInPool(ConnState{ConnRaw: "socks5://10.0.2.2:18100#renamed", ConnTab: id}, pool) {
		t.Error("a connection whose raw left the list but whose tab is in the pool was pushed out")
	}
	if autoConnInPool(ConnState{ConnRaw: keep.Raw, ConnTab: id}, []string{"another-tab"}) {
		t.Error("a config outside every pool tab counted as a candidate")
	}
}
