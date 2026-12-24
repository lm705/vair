package core

import (
	"strconv"

	"vair/internal/link"
)

// The rows of a tab: made from links, taken out, numbered.

// newEntry is a configuration as the list has it, not tested yet. One that
// cannot be read is there too, with the reason in place of a result.
func newEntry(raw string) *ConfigEntry {
	e := entryOf(EntryData{Raw: raw, PingStatus: StatusPending, Delay: -1, SpeedStatus: StatusPending})
	n, err := link.ParseNode(raw)
	if err != nil {
		e.Name = brokenConfigName(raw)
		// The scheme is known even so: a broken trojan:// link is shown as trojan,
		// not as the "vless" an empty protocol stands for.
		e.Protocol = internLow(link.SchemeProtocol(raw))
		e.PingStatus, e.PingErr = StatusFailed, err.Error()
		e.SpeedStatus, e.SpeedErr = StatusFailed, err.Error()
		return e
	}
	e.Name = n.Name
	e.Host, e.Port = n.Host, n.Port
	e.Network, e.Security, e.Protocol = internLow(n.Network), internLow(n.Security), internLow(string(n.Kind))
	return e
}

// number gives entries their places as indices. Caller holds state.mu for
// writing when the entries are in a tab.
func number(entries []*ConfigEntry) {
	for i, e := range entries {
		e.setIndex(i)
	}
}

func (e *ConfigEntry) setIndex(i int) {
	e.mu.Lock()
	e.Index = i
	e.mu.Unlock()
}

// setRows puts rows in place of a tab's.
func setRows(tabID string, rows []*ConfigEntry) {
	state.mu.Lock()
	state.tabEntries[tabID] = rows
	state.mu.Unlock()
	memInvalidate(tabID)
}

// removeRows takes the given configurations out of a tab, remembers them for
// the Undo, and says how many there were. What stays keeps its index: whatever
// was asked of a row a moment ago — a test under way, a menu — still finds it.
func removeRows(tabID string, gone map[*ConfigEntry]bool) int {
	if len(gone) == 0 {
		return 0
	}
	state.mu.Lock()
	src := state.tabEntries[tabID]
	kept := make([]*ConfigEntry, 0, len(src))
	var idx []int
	for _, e := range src {
		if gone[e] {
			idx = append(idx, e.Index)
		} else {
			kept = append(kept, e)
		}
	}
	if len(idx) == 0 {
		state.mu.Unlock()
		return 0
	}
	state.tabEntries[tabID] = kept
	rememberDelete(tabID, src, kept, entryIndices(src), entryIndices(kept))
	state.mu.Unlock()
	memInvalidate(tabID)
	if store == nil {
		return len(idx)
	}
	// All of them is one statement, far faster than 260k indices in parts.
	if len(kept) == 0 {
		dbPersist(tabID)
	} else if err := store.DeleteRows(tabID, idx); err != nil {
		vlog("warning", "removed configurations could not be deleted from the database: %v", err)
	}
	return len(idx)
}

// nodeKey is link.DedupHash for the window: two configurations with one key are the
// same server, whatever they are called and however their links are written. A
// string, because JavaScript does not hold 64 bits in a number.
func nodeKey(raw string) string {
	return strconv.FormatUint(uint64(link.DedupHash(raw)), 36)
}
