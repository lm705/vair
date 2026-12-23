package core

import "vair/internal/link"

// This file exposes the "add / edit / view config" flow to the shell bindings.
// A manual config is just a share-link URL built from the form (link.FormToURL) and
// fed through the normal parse/store path, so it behaves exactly like an
// imported one. See internal/link/serialize.go for the (tested) form↔URL conversion.

// ConfigURLResult carries a built share-link URL or a validation error string
// (errors are returned in-band, not as exceptions, so the modal can show a live
// preview / inline error while typing).
type ConfigURLResult struct {
	URL   string `json:"url"`
	Error string `json:"error,omitempty"`
	// Summary is what a JSON config was recognised as — engine, protocol,
	// server, transport — shown in place of its link, which is unreadable.
	Summary string `json:"summary,omitempty"`
}

// ConfigFormResult carries a form prefilled from an existing config, or an error.
type ConfigFormResult struct {
	Form  link.ConfigForm `json:"form"`
	Error string          `json:"error,omitempty"`
}

// BuildConfigURL serialises a form into its share-link URL (for the live preview
// and validation). It also round-trips through link.ParseNode so an invalid
// combination is caught before the user hits Add.
func BuildConfigURL(f link.ConfigForm) ConfigURLResult {
	u, err := link.FormToURL(f)
	if err != nil {
		return ConfigURLResult{Error: err.Error()}
	}
	n, err := link.ParseNode(u)
	if err != nil {
		return ConfigURLResult{Error: "the config didn't validate: " + err.Error()}
	}
	return ConfigURLResult{URL: u, Summary: link.JSONSummary(n)}
}

// ParseConfigToForm parses an existing raw config into a form (edit / view
// prefill). Returns an error string for a config the form model can't express.
func ParseConfigToForm(raw string) ConfigFormResult {
	n, err := link.ParseNode(raw)
	if err != nil {
		return ConfigFormResult{Error: err.Error()}
	}
	f := link.ConfigToForm(n)
	if f.Protocol == "" {
		return ConfigFormResult{Error: "this config type can't be edited in the form"}
	}
	return ConfigFormResult{Form: f}
}

// AddManualConfig builds the URL and appends it to a user tab (never the Sources
// tab). Returns "" on success or an error string. The caller (frontend) ensures
// tabID is a user tab — Add is offered only there.
func AddManualConfig(tabID string, f link.ConfigForm) string {
	if tabID == "" || tabID == "main" {
		return "configs can't be added to the Sources tab"
	}
	u, err := link.FormToURL(f)
	if err != nil {
		return err.Error()
	}
	if _, err := link.ParseNode(u); err != nil {
		return "the config didn't validate: " + err.Error()
	}
	// Not Paste: that scans arbitrary text for things that look like node URLs,
	// and the scanner deliberately ignores http:// — every subscription link and
	// half the comments in a config file start with one, and treating those as
	// nodes would turn a pasted subscription into hundreds of imaginary proxies.
	// A URL this function built a line ago needs no scanning; adding it directly
	// is both correct and the only way an http proxy can be added at all.
	if addBuiltConfig(tabID, u) == 0 {
		return "the config was built but could not be stored — the tab may be missing"
	}
	return ""
}

// addBuiltConfig appends one already-validated URL to a tab, with the same
// bookkeeping a paste does: indices, the active-tab mirror, the window cache and
// the persist. Returns how many were added (0 or 1).
func addBuiltConfig(tabID, raw string) int {
	e := newEntry(raw)
	BeginPaste(tabID)
	n := addRows(tabID, []*ConfigEntry{e})
	EndPaste(tabID)
	return n
}

// UpdateConfig replaces config idx in a user tab with a freshly serialised URL
// (the edit flow). Rebuilds the entry's display fields from the new raw, resets
// its stale test results, migrates raw-keyed references (last-connected / live
// connection), persists the whole tab, and emits entry_update. Returns "" on
// success or an error string.
func UpdateConfig(tabID string, idx int, raw string, f link.ConfigForm) string {
	if tabID == "" || tabID == "main" {
		return "Sources-tab configs can't be edited"
	}
	newRaw, err := link.FormToURL(f)
	if err != nil {
		return err.Error()
	}
	// link.ParseNode, not the list scanner: the scanner searches arbitrary text for
	// things that look like node URLs and deliberately ignores http://, so an
	// http proxy could never be saved no matter what was typed into the form —
	// and the message blamed the address, which was never the problem.
	if _, err := link.ParseNode(newRaw); err != nil {
		return "the config didn't validate: " + err.Error()
	}
	ne := newEntry(newRaw)
	// raw is the configuration the form was opened on: the tab's source may
	// have been refreshed while it was open, and the index then names another.
	entry, ok := entryFor(tabID, idx, raw)
	if !ok {
		return "config not found"
	}
	state.mu.Lock()
	entry.mu.Lock()
	oldRaw := entry.Raw
	entry.Raw, entry.Name = ne.Raw, ne.Name
	entry.Host, entry.Port = ne.Host, ne.Port
	entry.Network, entry.Security, entry.Protocol = ne.Network, ne.Security, ne.Protocol
	// Another server's results are not this one's. Another name leaves them:
	// renaming through the form used to throw them away as well.
	if link.DedupKey(oldRaw) != link.DedupKey(ne.Raw) {
		entry.clearResults()
	}
	entry.mu.Unlock()
	state.mu.Unlock()
	followRaw(oldRaw, ne.Raw)

	memInvalidate(tabID)
	dbPersist(tabID) // whole-tab write (host/port/etc. columns)
	state.broadcast(SSEEvent{Type: "entry_update", Payload: entryPayload(entry.snap()), Tab: tabID})
	loadedSignal(tabID)
	return ""
}
