package core

import (
	"slices"
	"strings"
	"unicode/utf8"

	"vair/internal/link"
)

// RenameEntry renames config idx in the active tab (not the Sources tab). It
// rewrites the node name in the raw URL, persists, migrates raw-keyed references
// (last-connected + live ConnState), and emits entry_update. Ported from 1.10
// handleRenameEntry. Returns false on the Sources tab / bad idx / empty name.
// raw is the configuration the table showed at idx (see resolveRows).
func RenameEntry(idx int, raw, name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	// 120 characters, not bytes: a cut by bytes split a Cyrillic letter in two
	// and left half of it in the name.
	if utf8.RuneCountInString(name) > maxEntryName {
		name = string([]rune(name)[:maxEntryName])
	}
	tabID := activeTabID()
	if tabID == "main" {
		return false
	}
	entry, ok := entryFor(tabID, idx, raw)
	if !ok {
		return false
	}
	state.mu.Lock()
	entry.mu.Lock()
	oldRaw := entry.Raw
	newRaw := link.SetNodeName(oldRaw, name)
	entry.Raw, entry.Name = newRaw, name
	now := entry.Index // where it is, not where the table had it
	entry.mu.Unlock()
	state.mu.Unlock()
	memInvalidate(tabID)
	if store != nil {
		if err := store.Rename(tabID, now, oldRaw, name, newRaw); err != nil {
			vlog("warning", "a new name could not be saved: %v", err)
		}
	}
	followRaw(oldRaw, newRaw)
	state.broadcast(SSEEvent{Type: "entry_update", Payload: entryPayload(entry.snap()), Tab: tabID})
	return true
}

// followRaw is called when a configuration's link was changed: what refers to
// it by the link — the last connection, the one under way, a chain, the permanent
// exit — goes on referring to it.
func followRaw(was, is string) {
	if was == is {
		return
	}
	// New slices: the old ones are in every copy of the settings and of the
	// connection handed out so far, which are read without a lock.
	replaced := func(raws []string) []string {
		if !slices.Contains(raws, was) {
			return raws
		}
		raws = slices.Clone(raws)
		for i := range raws {
			if raws[i] == was {
				raws[i] = is
			}
		}
		return raws
	}
	settingsMu.Lock()
	named := appSettings.LastConnectedRaw == was || slices.Contains(appSettings.LastConnectedChain, was)
	if appSettings.LastConnectedRaw == was {
		appSettings.LastConnectedRaw = is
	}
	appSettings.LastConnectedChain = replaced(appSettings.LastConnectedChain)
	exit := appSettings.PermanentExit != "" && sameServer(appSettings.PermanentExit, was) // as its row is marked
	if exit {
		appSettings.PermanentExit = is
	}
	now := appSettings
	settingsMu.Unlock()
	if named || exit {
		saveSettings()
	}
	if exit {
		broadcastSettings(now)
	}
	cm := state.conn
	cm.mu.Lock()
	if cm.state.ConnRaw == was {
		cm.state.ConnRaw = is
	}
	cm.state.ChainRaws = replaced(cm.state.ChainRaws)
	if cm.state.ExitRaw == was {
		cm.state.ExitRaw = is
	}
	cm.mu.Unlock()
}

// maxEntryName is the longest name a rename keeps, in characters.
const maxEntryName = 120

// nextEntryIndexLocked is the index the next config added to a tab should take:
// one past the highest one in use.
//
// NOT the number of entries. A delete leaves the survivors their indices (see
// DeleteEntries), so after one the count is smaller than the highest index and
// counting hands a new config an index another row already owns. Two rows with
// one index is not a cosmetic problem: memEntry answers with whichever the
// positional lookup lands on, so connecting to one row started the other config
// — and an entry_update about either rewrote both rows, which is the "the row
// showed something else for a moment" of it.
//
// Caller holds state.mu.
func nextEntryIndexLocked(tabID string) int {
	next := 0
	for _, e := range state.tabEntries[tabID] {
		if e.Index >= next {
			next = e.Index + 1
		}
	}
	return next
}

// DeleteEntries removes the given config indices from the active tab (not the
// Sources tab) in place — survivors keep their idx (consumers look up by idx, not
// position). Ported from 1.10 handleTabDeleteEntries. raws, when given, are the
// configurations the table showed at those indices (see resolveRows). Returns
// how many were removed; the delete can be undone (UndoDelete).
func DeleteEntries(indices []int, raws []string) int {
	id := activeTabID()
	if id == "main" || len(indices) == 0 {
		return 0
	}
	indices = resolveRows(id, indices, raws)
	if len(indices) == 0 {
		return 0
	}
	// Big deletes take a moment (the in-place rebuild + the SQLite delete of up
	// to 260k rows), so show the "Deleting configs…" spinner — 1.10 only above
	// 2000, to avoid a flicker on small deletes; loadedSignal clears it.
	big := len(indices) > 2000
	if big {
		state.mu.Lock()
		state.fetching[id] = true
		state.mu.Unlock()
		state.broadcast(SSEEvent{Type: "loading", Payload: map[string]string{"op": "delete"}, Tab: id})
	}
	at := make(map[int]bool, len(indices))
	for _, idx := range indices {
		at[idx] = true
	}
	gone := make(map[*ConfigEntry]bool, len(indices))
	state.mu.RLock()
	for _, e := range state.tabEntries[id] {
		if at[e.Index] {
			gone[e] = true
		}
	}
	state.mu.RUnlock()
	removed := removeRows(id, gone)
	// Spinner stays up for the whole operation (the 1.10 feel — the table is
	// replaced by "Deleting configs…" until it's done), then loadedSignal clears
	// it and the tab re-renders.
	if big {
		state.mu.Lock()
		delete(state.fetching, id)
		state.mu.Unlock()
	}
	loadedSignal(id)
	return removed
}

// DeleteDuplicatesOf removes every other copy of one configuration, keeping the
// one the user pointed at.
//
// "Another copy" is link.DedupKey's answer, not string equality: the same server
// arrives from different sources with its parameters in a different order, a
// transport spelled by an alias, defaults written out or left off, and a
// different name after the #. All of those are one server, and the table's own
// "hide duplicates" already treats them as one — this is the same question,
// asked destructively.
//
// The kept row keeps its index; the rest are removed by the ordinary delete
// path, so the tab is persisted and the table reloads exactly as it does for a
// manual delete. Returns how many went. raw is the configuration the table
// showed at idx (see resolveRows).
func DeleteDuplicatesOf(idx int, raw string) int {
	tabID := activeTabID()
	if tabID == "main" {
		return 0
	}
	keep, ok := entryFor(tabID, idx, raw)
	if !ok {
		return 0
	}
	idx = keep.snap().Index
	want := link.DedupKey(keep.snap().Raw)

	state.mu.RLock()
	entries := append([]*ConfigEntry(nil), state.tabEntries[tabID]...)
	state.mu.RUnlock()

	var doomed []int
	for _, e := range entries {
		es := e.snap()
		if es.Index == idx {
			continue
		}
		if link.DedupKey(es.Raw) == want {
			doomed = append(doomed, es.Index)
		}
	}
	if len(doomed) == 0 {
		return 0
	}
	return DeleteEntries(doomed, nil)
}
