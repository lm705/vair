package core

import (
	"fmt"
	"os"
	"slices"

	"vair/internal/dpi"
	"vair/internal/history"
	"vair/internal/link"

	"vair/internal/sysproxy"
)

// PreloadSettings loads just settings.json (fast) so the shell can size the
// window immediately; the heavy Init (SQLite + configs) then runs in the
// background while the window is already up.
func PreloadSettings() {
	migrateDataLayout()
	loadSettings()
}

// Init loads persisted state at startup: opens the SQLite store, loads tabs,
// pulls configs into the in-memory window store, and loads settings. The engine
// extraction + connect-path setup is wired separately by the shell (SetBinDir).
// May run AFTER the window is shown — it announces the loaded state at the end
// so an already-mounted frontend picks it up.
func Init() {
	// Crash recovery: a system proxy left set by a dirty exit.
	if _, err := sysproxy.ClearStale(); err != nil {
		vlog("error", "system proxy: the setting from before Vair could not be put back: %v", err)
	}
	migrateDataLayout()
	removeLeftoverConfigs()
	// The same idea one step further: a firewall block left standing by a crash
	// means a machine with no way out, and the marker on disk is the only thing
	// that knows how to undo it. After the data layout is settled, since that is
	// where the marker lives, and before anything else needs the network.
	//
	// Unless the user still wants it. A block standing from an earlier run is
	// only stale when nobody asked for it any more: with "keep blocking after
	// the tunnel is gone" still on, it is doing its job, and lifting it here
	// would put the machine on the open network for exactly as long as it takes
	// to notice. It comes down when the user says so — the red chip on the
	// connection bar, disconnect, or turning the setting off — and a start that
	// restores the connection simply brings the tunnel back under it.
	keepBlockAtStart()
	// And the engine's inbound rule, which belongs to a tunnel that is not
	// running: it names an adapter this session has not created yet.
	removeEngineFirewallRule()
	// The other half of a run that ended without a teardown: an engine still
	// running and the adapter it made, holding the default route into a tunnel
	// nothing is driving. After the block is settled, so the machine is never
	// unblocked and routed at the same time.
	sweepGhostTunnelAtStart()
	if s, err := openConfigStore(); err == nil {
		store = s
		go s.resultFlusher()
	}
	loadTabs()
	// Rows of tabs that the list does not have — it could not be read, or an
	// older build lost them — come back as tabs of their own rather than being
	// swept: the user's own configurations exist nowhere else.
	if store != nil {
		recoverOrphanTabs()
	}
	loadConfigsIntoMemory()
	saveTabs()
	loadSettings()
	// Announce to a frontend that may already be mounted (async startup).
	broadcastTabs()
	state.broadcast(SSEEvent{Type: "active_tab", Payload: activeTabID()})
	loadedSignal(activeTabID())
	dpi.ExpectAtLaunch() // before the connection below, which waits for it
	// Last, with the tabs and configurations in memory: the connection that was
	// up when the program closed.
	restoreLastSession()
}

// recoverOrphanTabs rebuilds tab metadata for any tab_id that has config rows
// in the DB but is missing from state.tabs (its tabs.json entry was lost). The
// configs are preserved; the tab reappears as a user tab with a recovered name.
func recoverOrphanTabs() {
	// First the tabs deleted last time whose rows were not yet removed when the
	// program closed: removed now, not brought back.
	for _, id := range tabsBeingDeleted() {
		if store.deleteTabRows(id) == nil {
			markTabDeleting(id, false)
		}
	}
	dbIDs, err := store.distinctTabIDs()
	if err != nil {
		return
	}
	state.mu.Lock()
	have := make(map[string]struct{}, len(state.tabs))
	for _, t := range state.tabs {
		have[t.ID] = struct{}{}
	}
	recovered := 0
	for _, id := range dbIDs {
		if id == "main" {
			continue
		}
		if _, ok := have[id]; ok {
			continue
		}
		state.tabs = append(state.tabs, Tab{
			ID:       id,
			Name:     fmt.Sprintf("Recovered %d", recovered+1),
			IsMain:   false,
			Closable: true,
		})
		recovered++
	}
	state.mu.Unlock()
	if recovered > 0 {
		fmt.Fprintf(os.Stderr, "ℹ recovered %d tab(s) from the store (metadata was missing from tabs.json)\n", recovered)
	}
}

// Row is the table DTO sent to the frontend (clean — no mutex; JSON keys match
// the Ф0 ConfigService so the existing virtual table renders it unchanged).
type Row struct {
	Index     int     `json:"index"`
	Raw       string  `json:"raw"` // full config URL
	Key       string  `json:"key"` // which server it is (nodeKey): the connected row, the "last" badge
	Name      string  `json:"name"`
	Host      string  `json:"host"`
	Port      int     `json:"port"`
	Net       string  `json:"net"`
	Sec       string  `json:"sec"`
	Proto     string  `json:"proto"`
	Ping      int     `json:"ping"`
	Speed     float64 `json:"speed"`      // MB/s from the last speed test (0 = untested)
	SpeedLive float64 `json:"speed_live"` // MB/s streaming in while a speed test runs
	PingSt    string  `json:"ping_st"`    // "" | testing_ping | ok | failed | …
	SpeedSt   string  `json:"speed_st"`   // "" | testing_speed | ok | failed | skipped | …
	PingErr   string  `json:"ping_err"`   // failed-pill text ("timeout", …)
	SpeedErr  string  `json:"speed_err"`  // failed-pill text ("tiny response", …)
	// The exit IP check: "" | testing_exit | ok | failed, the address, its
	// country (code and name), city and network, or why it failed.
	ExitSt      string `json:"exit_st,omitempty"`
	ExitIP      string `json:"exit_ip,omitempty"`
	ExitCC      string `json:"exit_cc,omitempty"`
	ExitCountry string `json:"exit_country,omitempty"`
	ExitCity    string `json:"exit_city,omitempty"`
	ExitISP     string `json:"exit_isp,omitempty"`
	ExitErr     string `json:"exit_err,omitempty"`
	Fav         bool   `json:"fav"` // floated to the top + starred
	// Stab is the measurement history behind this config — the share of checks
	// it answered and the last delays — or nil while nothing has been recorded.
	Stab *history.Stability `json:"stab,omitempty"`
}

// UITheme exposes the colour scheme ("light" or "" / "dark") to the shell — the
// native window/webview background must match the theme, or the compositor lag
// during a live resize flashes the mismatched colour (black on a light theme).
func UITheme() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.Theme
}

// ActiveTab returns the id of the currently active tab.
func ActiveTab() string { return activeTabID() }

// TableTab is the tab the config table displays — now the active tab (driven by
// the tab bar). Kept as a named alias so Window/Count/Connect/tests share it.
func TableTab() string { return activeTabID() }

// tabExcludeFilter returns the tab's exclude rules when the filter is enabled,
// nil otherwise. Applied as a VIEW filter on read (memWindow), so toggling the
// filter on/off re-filters the visible list instantly with no re-fetch and no
// data loss — the store keeps every fetched config.
func tabExcludeFilter(tabID string) []string {
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, t := range state.tabs {
		if t.ID == tabID {
			if t.ExcludeDisabled {
				return nil
			}
			return t.ExcludeFilter
		}
	}
	return nil
}

// tabDedupHide reports whether the tab's per-tab dedup mode is "hide" (a
// reversible view filter). "delete" already removed the dupes server-side, so
// only "hide" affects the windowed read.
func tabDedupHide(tabID string) bool {
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, t := range state.tabs {
		if t.ID == tabID {
			return t.DedupMode == "hide"
		}
	}
	return false
}

// Window returns rows [offset, offset+limit) of a tab plus the total matching
// count, applying the given sort/filter and the tab's own dedup mode. Only the
// visible slice is materialised (the low-RAM windowed read).
func Window(tabID, sort, filter string, proto []string, offset, limit int) ([]Row, int) {
	settingsMu.RLock()
	favs := append([]string(nil), appSettings.Favorites...)
	settingsMu.RUnlock()
	favSet := make(map[string]struct{}, len(favs))
	for _, f := range favs {
		favSet[link.NodeBody(f)] = struct{}{}
	}
	q := windowQuery{sort: sort, filter: filter, proto: proto, dedupHide: tabDedupHide(tabID), exclude: tabExcludeFilter(tabID), offset: offset, limit: limit, favorites: favs}
	entries, total, _ := memWindow(tabID, q, favs, false)
	rows := make([]Row, len(entries))
	for i, e := range entries {
		_, fav := favSet[link.NodeBody(e.Raw)]
		rows[i] = Row{
			Index: e.Index, Raw: e.Raw, Key: nodeKey(e.Raw), Name: e.Name, Host: e.Host, Port: e.Port,
			Net: link.ShownNetwork(e.Network), Sec: e.Security, Proto: e.Protocol,
			Ping: int(e.Delay), Speed: e.SpeedMBps, SpeedLive: e.SpeedLive,
			PingSt: string(e.PingStatus), SpeedSt: string(e.SpeedStatus),
			PingErr: e.PingErr, SpeedErr: e.SpeedErr, Fav: fav,
			ExitSt: string(e.ExitStatus), ExitIP: e.ExitIP, ExitCC: e.ExitCC, ExitCountry: e.ExitCountry,
			ExitCity: e.ExitCity, ExitISP: e.ExitISP, ExitErr: e.ExitErr,
			Stab: history.StabilityFor(hashBody(e.Raw)),
		}
	}
	return rows, total
}

// WindowCount returns how many configs in the tab match the filter (the size the
// virtual table is laid out to).
func WindowCount(tabID, filter string, proto []string) int {
	settingsMu.RLock()
	favs := append([]string(nil), appSettings.Favorites...)
	settingsMu.RUnlock()
	q := windowQuery{sort: "idx", filter: filter, proto: proto, dedupHide: tabDedupHide(tabID), exclude: tabExcludeFilter(tabID), offset: 0, limit: 0, favorites: favs}
	_, total, _ := memWindow(tabID, q, favs, false)
	return total
}

// StatsDTO feeds the header (configs / ping ok / failed / best ping / best speed
// / traffic).
type StatsDTO struct {
	Configs int `json:"configs"`
	PingOK  int `json:"ping_ok"`
	Failed  int `json:"failed"`
	// Removable is how many rows "Delete failed" removes. Failed counts failed
	// pings in the filtered view; this counts failed pings and failed speed
	// tests across the whole tab, because that is what the action removes.
	Removable int     `json:"removable"`
	BestPing  int64   `json:"best_ping"`  // ms; 0 = none
	BestSpeed float64 `json:"best_speed"` // MB/s; 0 = none
	TotalUp   int64   `json:"total_up"`
	TotalDown int64   `json:"total_down"`
}

// Stats returns header stats for the tab under the current filter/proto and the
// tab's dedup mode.
func Stats(tabID, filter string, proto []string) StatsDTO {
	settingsMu.RLock()
	favs := append([]string(nil), appSettings.Favorites...)
	tup, tdown := appSettings.StatsTotalUp, appSettings.StatsTotalDown
	settingsMu.RUnlock()
	q := windowQuery{sort: "idx", filter: filter, proto: proto, dedupHide: tabDedupHide(tabID), exclude: tabExcludeFilter(tabID), offset: 0, limit: 0, favorites: favs}
	_, _, st := memWindow(tabID, q, favs, true) // withStats
	return StatsDTO{
		Configs: st.total, PingOK: st.ok, Failed: st.fail, Removable: failedCount(tabID),
		BestPing: st.minPing, BestSpeed: st.maxSpeed,
		TotalUp: tup, TotalDown: tdown,
	}
}

// ToggleFavorite stars/unstars row idx (keyed by node body so it survives rename
// and works across tabs), persists, and re-sorts. Returns the new favorite state.
func ToggleFavorite(idx int, raw string) bool {
	e, ok := entryFor(TableTab(), idx, raw)
	if !ok {
		return false
	}
	body := link.NodeBody(e.Raw)
	settingsMu.Lock()
	favs := appSettings.Favorites
	found := -1
	for i, f := range favs {
		if link.NodeBody(f) == body {
			found = i
			break
		}
	}
	nowFav := found < 0
	// A new list each time: the old one is in every copy of the settings handed
	// out so far, and those are read without the lock.
	if nowFav {
		appSettings.Favorites = append(slices.Clone(favs), body)
	} else {
		appSettings.Favorites = slices.Delete(slices.Clone(favs), found, found+1)
	}
	settingsMu.Unlock()
	saveSettings()
	loadedSignal(TableTab()) // favorites float to the top → re-sort
	return nowFav
}

// EnsureUserTab returns the id of the first non-main tab, creating one if none
// exists (configs can't be pasted into the main/Sources tab).
func EnsureUserTab() string {
	state.mu.Lock()
	for _, t := range state.tabs {
		if !t.IsMain {
			state.mu.Unlock()
			return t.ID
		}
	}
	id := newTabLocked().ID
	state.mu.Unlock()
	broadcastTabs()
	saveTabs()
	return id
}

// PasteTarget is the tab a paste into tabID goes to, made the active one: tabID
// itself, or a tab of the user's when it is Sources, which takes none, or a tab
// that is gone.
func PasteTarget(tabID string) string {
	own := false
	state.mu.RLock()
	for _, t := range state.tabs {
		if t.ID == tabID && !t.IsMain {
			own = true
			break
		}
	}
	state.mu.RUnlock()
	if !own {
		tabID = EnsureUserTab()
	}
	if ActiveTab() != tabID {
		SwitchTab(tabID)
	}
	return tabID
}

// ── Paste (chunk-streamed) ─────────────────────────────────────────────────
// A large paste arrives from the frontend in several ≤40MB chunks (Wails caps
// a single binding call at 64MB). BeginPaste pins the TARGET TAB up front (so
// switching tabs mid-paste can't reroute later chunks), shows the spinner and
// keeps the tab marked fetching; PasteChunk parses + appends IN MEMORY only;
// EndPaste persists the whole tab with one write: a write per chunk was O(n²).

// BeginPaste marks tabID as loading for the duration of a (possibly
// multi-chunk) paste.
func BeginPaste(tabID string) {
	state.mu.Lock()
	state.fetching[tabID] = true
	state.mu.Unlock()
	state.broadcast(SSEEvent{Type: "loading", Payload: nil, Tab: tabID})
}

// PasteChunk parses one chunk and appends the entries to the tab in memory.
// Returns how many configs the chunk contained.
func PasteChunk(tabID, raw string) int { return addRows(tabID, parseConfigLines(raw)) }

// PasteContents is what a text holds, before anything of it is added.
type PasteContents struct {
	Configs int `json:"configs"`
	// Names are the first few, each with its protocol.
	Names []PastedName `json:"names,omitempty"`
}

// PastedName is one of them.
type PastedName struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
}

// pasteNamesShown is how many configurations of a text are named.
const pasteNamesShown = 5

// ReadPaste says what PasteChunk would add from a text: the window asks before
// it takes what a vair:// link brought, and has to show all of it. It read the
// text by itself, and a list in base64 came out as no configurations at all.
func ReadPaste(raw string) PasteContents {
	entries := parseConfigLines(raw)
	c := PasteContents{Configs: len(entries)}
	for _, e := range entries[:min(len(entries), pasteNamesShown)] {
		c.Names = append(c.Names, PastedName{Name: e.Name, Protocol: e.Protocol})
	}
	return c
}

// addRows puts configurations at the end of a tab, in memory only, and returns
// how many went in: none when the tab is gone.
func addRows(tabID string, entries []*ConfigEntry) int {
	if len(entries) == 0 {
		return 0
	}
	state.mu.Lock()
	defer memInvalidate(tabID)
	defer state.mu.Unlock()
	if tabLocked(tabID) == nil {
		return 0
	}
	base := nextEntryIndexLocked(tabID)
	for i, e := range entries {
		e.Index = base + i
	}
	state.tabEntries[tabID] = append(state.tabEntries[tabID], entries...)
	return len(entries)
}

// EndPaste finishes a paste. The configs are already in memory (PasteChunk),
// so the UI is refreshed IMMEDIATELY — the spinner clears and the table renders
// from memory — and the (slower) SQLite persist runs after, without the user
// waiting on it.
func EndPaste(tabID string) {
	state.mu.Lock()
	delete(state.fetching, tabID)
	state.mu.Unlock()
	loadedSignal(tabID) // UI shows the pasted configs now (served from memory)
	dbPersist(tabID)
}

// Paste ingests raw config lines into a tab in one shot (small pastes, tests).
func Paste(tabID, raw string) int {
	BeginPaste(tabID)
	n := PasteChunk(tabID, raw)
	EndPaste(tabID)
	return n
}

// entryEvent is what an entry_update carries: the entry itself, plus the things
// about it that are NOT stored on it.
//
// Stability is computed from the measurement history, keyed by the config's
// body, and so it never travelled with the entry — the table only ever saw it
// in a window fetch. A manual ping updated the history and patched the row from
// the entry, which has no stability on it, so the column kept its old value
// until something re-fetched the window. RELOAD did; nothing else had to.
//
// The entry is embedded, so the JSON is the entry's own fields plus this one and
// the frontend's patch is unchanged apart from reading it.
type entryEvent struct {
	ConfigEntry
	Stab *history.Stability `json:"stab,omitempty"`
}

// entryPayload wraps a snapshot for broadcasting. Every entry_update goes
// through it, so anything else computed rather than stored has one place to be
// added.
func entryPayload(e ConfigEntry) entryEvent {
	// The row a result updates shows its transport the way the table does.
	e.Network = link.ShownNetwork(e.Network)
	return entryEvent{ConfigEntry: e, Stab: history.StabilityFor(hashBody(e.Raw))}
}
