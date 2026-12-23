package core

import (
	"strings"
	"testing"
	"unicode/utf8"

	"vair/internal/link"
)

func rowNames(tabID string) string {
	state.mu.RLock()
	defer state.mu.RUnlock()
	var out []string
	for _, e := range state.tabEntries[tabID] {
		out = append(out, e.Name)
	}
	return strings.Join(out, ",")
}

func rawOf(tabID, name string) (int, string) {
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, e := range state.tabEntries[tabID] {
		if e.Name == name {
			return e.Index, e.Raw
		}
	}
	return -1, ""
}

// renumberWithNewFirst is what a refresh of a source does when the source put
// a new server at the top: the same configurations, numbered again.
func renumberWithNewFirst(t *testing.T, tabID string) {
	t.Helper()
	added := parseConfigLines(configLines("XXX"))
	state.mu.Lock()
	all := append(added, state.tabEntries[tabID]...)
	for i, e := range all {
		e.Index = i
	}
	state.tabEntries[tabID] = all
	state.mu.Unlock()
	memInvalidate(tabID)
}

// B was selected; the source refreshed and put X first, so B's old index is
// A's now. Delete removed A. With the configuration sent along, it removes B.
func TestADeleteAfterARefreshRemovesTheSelectedConfig(t *testing.T) {
	const tab = "undo-stale"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB", "CCC"))
	idxB, rawB := rawOf(tab, "BBB")

	renumberWithNewFirst(t, tab)
	if n := DeleteEntries([]int{idxB}, []string{rawB}); n != 1 {
		t.Fatalf("removed %d", n)
	}
	if got := rowNames(tab); got != "XXX,AAA,CCC" {
		t.Errorf("left %q, want B gone and A kept", got)
	}
	// A configuration that is no longer in the tab removes nothing.
	if n := DeleteEntries([]int{1}, []string{rawB}); n != 0 || rowNames(tab) != "XXX,AAA,CCC" {
		t.Errorf("a gone configuration removed %d rows: %q", n, rowNames(tab))
	}
	// IndicesOf finds where a selection went.
	_, rawC := rawOf(tab, "CCC")
	if got := IndicesOf(tab, []string{rawC, rawB}); got[0] != 3 || got[1] != -1 {
		t.Errorf("IndicesOf = %v, want [3 -1]", got)
	}
}

// The same for a rename: the row the menu was opened on is renamed, not the one
// that took its index.
func TestARenameAfterARefreshRenamesTheShownConfig(t *testing.T) {
	const tab = "undo-rename"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB"))
	idxB, rawB := rawOf(tab, "BBB")
	renumberWithNewFirst(t, tab)
	if !RenameEntry(idxB, rawB, "B2") {
		t.Fatal("rename refused")
	}
	if got := rowNames(tab); got != "XXX,AAA,B2" {
		t.Errorf("names %q", got)
	}
}

// 120 characters, never half of one.
func TestARenameCutsByCharacters(t *testing.T) {
	const tab = "undo-cut"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA"))
	idx, raw := rawOf(tab, "AAA")
	if !RenameEntry(idx, raw, "A"+strings.Repeat("Я", 200)) {
		t.Fatal("rename refused")
	}
	name := rowNames(tab)
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) != maxEntryName {
		t.Errorf("name: valid %v, %d characters", utf8.ValidString(name), utf8.RuneCountInString(name))
	}
}

// Undo puts the rows back where they were, with what was measured on them.
func TestUndoPutsADeleteBack(t *testing.T) {
	const tab = "undo-back"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB", "CCC", "DDD"))
	state.mu.Lock()
	state.tabEntries[tab][1].Delay, state.tabEntries[tab][1].PingStatus = 77, StatusOK
	state.mu.Unlock()

	DeleteEntries([]int{1, 2}, nil)
	n, why := UndoDelete()
	if n != 2 || why != "" {
		t.Fatalf("undo: %d, %q", n, why)
	}
	if got := rowNames(tab); got != "AAA,BBB,CCC,DDD" {
		t.Errorf("after undo %q", got)
	}
	if got := indicesOf(tab); got[1] != 1 || got[2] != 2 {
		t.Errorf("indices %v", got)
	}
	state.mu.RLock()
	d := state.tabEntries[tab][1].Delay
	state.mu.RUnlock()
	if d != 77 {
		t.Errorf("the result measured on B was lost: %d", d)
	}
	if _, why := UndoDelete(); why != undoNothing {
		t.Errorf("a second undo: %q", why)
	}
}

// Anything that changed the tab after the delete ends the undo: putting the
// old list back would undo that change too.
func TestUndoRefusesAfterTheTabChanged(t *testing.T) {
	const tab = "undo-changed"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB", "CCC"))
	DeleteEntries([]int{0}, nil)
	PasteChunk(tab, configLines("NEW"))
	if n, why := UndoDelete(); n != 0 || why != undoChanged {
		t.Errorf("undo after a paste: %d, %q", n, why)
	}
	if got := rowNames(tab); got != "BBB,CCC,NEW" {
		t.Errorf("the refused undo changed the tab: %q", got)
	}
}

// "Delete failed ping/speed" leaves the other rows their numbers, like any
// delete, and its undo puts the failed ones back in their places.
func TestUndoPutsFailedRowsBack(t *testing.T) {
	const tab = "undo-failed"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB", "CCC"))
	state.mu.Lock()
	state.tabEntries[tab][1].PingStatus = StatusFailed
	state.mu.Unlock()
	if n := DeleteFailed(tab); n != 1 {
		t.Fatalf("DeleteFailed removed %d", n)
	}
	if got := indicesOf(tab); len(got) != 2 || got[1] != 2 {
		t.Fatalf("after the delete %v", got)
	}
	if n, why := UndoDelete(); n != 1 || why != "" {
		t.Fatalf("undo: %d %q", n, why)
	}
	if got := rowNames(tab); got != "AAA,BBB,CCC" {
		t.Errorf("after undo %q", got)
	}
	if got := indicesOf(tab); got[0] != 0 || got[1] != 1 || got[2] != 2 {
		t.Errorf("indices %v", got)
	}
}

// The same for the buttons of a row: they go to the configuration that was
// pressed, wherever a refresh has put it.
func TestARowsButtonsFollowItsConfig(t *testing.T) {
	const tab = "buttons-stale"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB", "CCC"))
	idxB, rawB := rawOf(tab, "BBB")
	renumberWithNewFirst(t, tab)

	settingsMu.Lock()
	saved := appSettings.Favorites
	appSettings.Favorites = nil
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings.Favorites = saved; settingsMu.Unlock() })

	if !ToggleFavorite(idxB, rawB) {
		t.Fatal("the star was not put on")
	}
	before := GetSettings()
	if len(before.Favorites) != 1 || before.Favorites[0] != link.NodeBody(rawB) {
		t.Errorf("starred %q, want B", before.Favorites)
	}
	// Settings handed out earlier keep what they said.
	_, rawC := rawOf(tab, "CCC")
	ToggleFavorite(0, rawC)
	both := GetSettings()
	ToggleFavorite(idxB, rawB)
	if len(both.Favorites) != 2 || both.Favorites[0] != link.NodeBody(rawB) {
		t.Errorf("a copy of the settings changed after the fact: %q", both.Favorites)
	}

	if why := Connect(idxB, "vless://gone", "proxy"); why != configGone {
		t.Errorf("connecting to a configuration that is gone said %q", why)
	}
}
