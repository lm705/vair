package core

// The settings of a tab, its scheduled refresh and RELOAD. Loading the sources
// themselves is in tabfetch.go.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// SourcesInfo returns the built-in SOURCES tab URLs (compiled in, read-only —
// shown in the Sources settings modal with copy/QR buttons).
func SourcesInfo() []string {
	urls := make([]string, 0, len(sourceDefs))
	for _, s := range sourceDefs {
		if s.URL != "" {
			urls = append(urls, s.URL)
		}
	}
	return urls
}

// startAutoRefresh periodically checks all tabs and refreshes those with
// RefreshMin > 0 (ported verbatim from 1.10 routes.go). Runs for the app's
// lifetime; started by StartBackground.
func startAutoRefresh() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	lastRefresh := make(map[string]time.Time)
	for range ticker.C {
		state.mu.RLock()
		tabs := make([]Tab, len(state.tabs))
		copy(tabs, state.tabs)
		state.mu.RUnlock()

		settingsMu.RLock()
		srcEnabled := appSettings.SourcesEnabled
		settingsMu.RUnlock()

		for _, t := range tabs {
			// Auto-refresh toggled off for this tab → skip (interval is preserved).
			if t.RefreshDisabled || t.RefreshMin <= 0 {
				continue
			}
			if t.IsMain && !srcEnabled {
				continue
			}
			// First time we see this tab (app startup, or a just-added tab): start
			// its clock now so the first auto-refresh lands one full interval later,
			// not on the next 1-minute tick.
			if _, seen := lastRefresh[t.ID]; !seen {
				lastRefresh[t.ID] = time.Now()
				continue
			}
			if time.Since(lastRefresh[t.ID]) < time.Duration(t.RefreshMin)*time.Minute {
				continue
			}
			lastRefresh[t.ID] = time.Now()
			// The per-tab "test after auto-refresh" (runAfterRefreshTest) runs ONLY
			// here — the auto-refresh path — so a manual RELOAD never triggers it.
			if t.IsMain {
				// Scheduled auto-refresh is a background refresh — silent (no spinner).
				go func() { fetchAndInitSilent(true); runAfterRefreshTest("main") }()
			} else if len(t.SourceURLs) > 0 || len(t.SourceFiles) > 0 || t.gitHubReady() {
				id := t.ID
				go func() {
					if fetchTab(id, fetchScheduled) {
						runAfterRefreshTest(id)
					}
				}()
			} else {
				// Pasted-only tab: no source to re-fetch, but the user set a refresh
				// interval. Honor it by resetting test results (a real reload would),
				// then re-test if it's an auto-connect candidate.
				tabID := t.ID
				go func() { refreshSourcelessTab(tabID); runAfterRefreshTest(tabID) }()
			}
		}
	}
}

// isSubscriptionURL reports whether s is a single bare http(s) link.
func isSubscriptionURL(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// addTabSourcesNoFetch registers URLs and/or files as a tab's sources WITHOUT
// starting a fetch, and returns how many were new. The drag-and-drop import
// adds several at once and then runs one fetchTab: adding them one by one
// would start a fetch per source, each replacing the tab's entries, so the user
// saw configs trickle in.
func addTabSourcesNoFetch(id string, urls []string, files []TabFile) (addedURLs, addedFiles int, ok bool) {
	if id == "" || id == "main" {
		return 0, 0, false
	}
	state.mu.Lock()
	t := tabLocked(id)
	if t == nil {
		state.mu.Unlock()
		return 0, 0, false
	}
	// New lists: the old ones are in every copy of the tab handed out so far.
	t.SourceURLs, t.SourceFiles = slices.Clone(t.SourceURLs), slices.Clone(t.SourceFiles)
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if isSubscriptionURL(u) && !strInSlice(u, t.SourceURLs) {
			t.SourceURLs = append(t.SourceURLs, u)
			addedURLs++
		}
	}
	for _, f := range files {
		if f.Path != "" && !tabHasFile(t.SourceFiles, f.Path) {
			t.SourceFiles = append(t.SourceFiles, f)
			addedFiles++
		}
	}
	state.mu.Unlock()
	if addedURLs > 0 || addedFiles > 0 {
		broadcastTabs()
		saveTabs()
	}
	return addedURLs, addedFiles, true
}

// tabHasFile reports whether a file path is already among a tab's source files.
func tabHasFile(files []TabFile, path string) bool {
	for _, f := range files {
		if f.Path == path {
			return true
		}
	}
	return false
}

// AddTabSourceURL appends a subscription URL to a tab's persistent Source URLs
// and re-fetches (1.10 handleTabAddURL — used by QR scans / pasted links /
// vair:// deep links). Returns false when the URL was already there (or the
// tab is main / not found / not a URL).
func AddTabSourceURL(id, u string) bool {
	if added, _, ok := addTabSourcesNoFetch(id, []string{u}, nil); !ok || added == 0 {
		return false
	}
	state.broadcast(SSEEvent{Type: "loading", Payload: nil, Tab: id})
	go fetchTab(id, fetchAsked) // the whole set, the new one included
	return true
}

// TabDetail returns the full tab (sources, subs, filters) for the settings modal.
func TabDetail(id string) Tab {
	state.mu.RLock()
	defer state.mu.RUnlock()
	if t := tabLocked(id); t != nil {
		return *t
	}
	return Tab{}
}

// TabSettingsReq mirrors the 1.10 /api/tab/set-url payload.
type TabSettingsReq struct {
	URLs            []string  `json:"urls"`
	DisabledURLs    []string  `json:"disabled_urls"`
	Files           []TabFile `json:"files"`
	RefreshMin      int       `json:"refresh_min"`
	ExcludeFilter   []string  `json:"exclude_filter"`
	ExcludeDisabled bool      `json:"exclude_disabled"`
	RefreshDisabled bool      `json:"refresh_disabled"`
	DedupMode       string    `json:"dedup_mode"` // "" | "hide" | "delete"
	// "" / "ping" / "speed" — test to run after a scheduled auto-refresh.
	AutoRefreshTest string `json:"auto_refresh_test"`
	// Per-tab GitHub private-repo import via PAT.
	GitHubEnabled bool   `json:"github_enabled"`
	GitHubOwner   string `json:"github_owner"`
	GitHubRepo    string `json:"github_repo"`
	GitHubFile    string `json:"github_file"`
	// GitHubPAT replaces the stored token when not empty; empty keeps it, unless
	// GitHubPATClear asks for it to be removed. The dialog never receives the
	// stored token (Tab.MarshalJSON), so an empty field means "unchanged".
	GitHubPAT      string `json:"github_pat"`
	GitHubPATClear bool   `json:"github_pat_clear"`
}

func strSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// tabFilesKey produces a deterministic string for change-detection on a list
// of files. Two file lists are "the same set of sources" if their (name,path)
// pairs match in order. Size/mtime are intentionally NOT part of the key —
// content changes on disk are picked up by RELOAD, not by save.
func tabFilesKey(files []TabFile) string {
	var sb strings.Builder
	for _, f := range files {
		sb.WriteString(f.Name)
		sb.WriteByte('|')
		sb.WriteString(f.Path)
		if f.Disabled {
			sb.WriteString("|off") // toggling on/off changes what gets fetched
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// githubKey produces a deterministic string for change-detection on a tab's
// GitHub import config. A disabled import collapses to "" so toggling it off
// (or editing fields while disabled) is treated as "no GitHub source".
func githubKey(enabled bool, owner, repo, file, pat string) string {
	// Only a complete import is a source. The switch on with the fields still
	// empty — or half filled — used to count as a change of sources, and on a
	// tab of its own configurations that change emptied it.
	if !enabled || owner == "" || repo == "" || file == "" || pat == "" {
		return ""
	}
	return owner + "\x00" + repo + "\x00" + file + "\x00" + pat
}

// SetTabSettings applies the tab-settings modal state (1.10 handleTabSetURL):
// updates the tab, re-fetches sources when they changed, applies delete-dedup
// on transition, or clears the store when all sources were removed.
func SetTabSettings(id string, req TabSettingsReq) {
	// Normalize the mode. Empty or unrecognized → "" (off).
	newMode := req.DedupMode
	switch newMode {
	case "off":
		newMode = ""
	case "hide", "delete", "":
		// recognized
	default:
		newMode = ""
	}

	// Clean URLs. Each once: the same link twice was fetched twice and put
	// every one of its configurations in the tab twice.
	var cleanURLs []string
	for _, u := range req.URLs {
		u = strings.TrimSpace(u)
		if u != "" && !strInSlice(u, cleanURLs) {
			cleanURLs = append(cleanURLs, u)
		}
	}
	// Disabled URLs: keep only those still present in the URL list (drop stale
	// entries for sources the user removed) so SourceDisabled never lingers.
	var cleanDisabled []string
	for _, u := range req.DisabledURLs {
		u = strings.TrimSpace(u)
		if u != "" && strInSlice(u, cleanURLs) && !strInSlice(u, cleanDisabled) {
			cleanDisabled = append(cleanDisabled, u)
		}
	}
	// Clean files: every file needs a Path (the native picker always provides
	// one). Stat each path to refresh size/mtime for display; content is read
	// lazily by fetchTab.
	var cleanFiles []TabFile
	for _, f := range req.Files {
		f.Name = strings.TrimSpace(f.Name)
		f.Path = strings.TrimSpace(f.Path)
		if f.Path == "" {
			continue
		}
		if f.Name == "" {
			f.Name = filepath.Base(f.Path)
		}
		if info, err := os.Stat(f.Path); err == nil {
			f.Size = info.Size()
			f.Mtime = info.ModTime().Unix()
		}
		cleanFiles = append(cleanFiles, f)
	}

	// GitHub import fields: trim, strip a leading "/" off the file path.
	ghEnabled := req.GitHubEnabled
	ghOwner := strings.TrimSpace(req.GitHubOwner)
	ghRepo := strings.TrimSpace(req.GitHubRepo)
	ghFile := strings.TrimLeft(strings.TrimSpace(req.GitHubFile), "/")
	ghPAT := strings.TrimSpace(req.GitHubPAT)
	if ghPAT == "" && !req.GitHubPATClear {
		ghPAT = TabDetail(id).GitHubPAT // unchanged: the dialog does not have it
	}

	test := cleanRefreshTest(req.AutoRefreshTest)

	state.mu.Lock()
	t := tabLocked(id)
	if t == nil {
		state.mu.Unlock()
		return
	}
	was := *t
	if !t.IsMain {
		t.SourceURLs, t.SourceDisabled, t.SourceFiles = cleanURLs, cleanDisabled, cleanFiles
		t.DedupMode = newMode
		t.GitHubEnabled = ghEnabled
		t.GitHubOwner, t.GitHubRepo, t.GitHubFile, t.GitHubPAT = ghOwner, ghRepo, ghFile, ghPAT
	}
	t.RefreshMin, t.RefreshDisabled, t.AutoRefreshTest = max(req.RefreshMin, 0), req.RefreshDisabled, test
	t.ExcludeFilter, t.ExcludeDisabled = req.ExcludeFilter, req.ExcludeDisabled
	// The built-in list's sources are not set here.
	sourcesChanged := !t.IsMain && sourcesKey(&was) != sourcesKey(t)
	hasSource := len(t.SourceURLs) > 0 || len(t.SourceFiles) > 0 || t.gitHubReady()
	cleared := false
	if sourcesChanged {
		// Whatever is still loading was asked of the sources before this.
		dropFetchLocked(id)
		if !hasSource {
			// All sources removed: what they said of themselves goes, and the rows
			// when they came from those sources. A tab whose rows are its own (a
			// link typed and erased that never loaded) keeps them.
			cleared = t.SourceLoaded
			t.Subs, t.GitHubError, t.SourceLoaded = nil, "", false
			if cleared {
				state.tabEntries[id] = nil
			}
		}
	}
	state.mu.Unlock()
	broadcastTabs()
	saveTabs()

	// Neither of these needs the sources again: switching to "delete" drops the
	// duplicates from the list there is, and the exclude filter only decides
	// what of it is shown.
	if newMode == "delete" && was.DedupMode != "delete" && !was.IsMain {
		applyDeleteDedupInPlace(id)
	}
	if was.ExcludeDisabled != req.ExcludeDisabled || !strSlicesEqual(was.ExcludeFilter, req.ExcludeFilter) {
		loadedSignal(id)
	}
	switch {
	case !sourcesChanged:
	case hasSource:
		state.broadcast(SSEEvent{Type: "loading", Payload: nil, Tab: id})
		go fetchTab(id, fetchAsked)
	default:
		memInvalidate(id)
		loadedSignal(id)
		if cleared {
			dbPersist(id)
		}
	}
}

// sourcesKey is what decides what a tab's sources give: a change of it is a
// reason to load them again.
func sourcesKey(t *Tab) string {
	return strings.Join(t.SourceURLs, "|") + "\x00" + strings.Join(t.SourceDisabled, "|") + "\x00" +
		tabFilesKey(t.SourceFiles) + "\x00" +
		githubKey(t.GitHubEnabled, t.GitHubOwner, t.GitHubRepo, t.GitHubFile, t.GitHubPAT)
}

// cleanRefreshTest is a test after a refresh: "ping", "speed" or none.
func cleanRefreshTest(v string) string {
	if v == "ping" || v == "speed" {
		return v
	}
	return ""
}

// SetTabRefresh changes only a tab's auto-refresh: the switch, the interval
// and the test after a scheduled refresh. The AUTO panel edits these for each
// candidate tab; SetTabSettings would need the whole dialog's state, sources
// included. The tab-settings dialog learns of the change from "tabs_update".
func SetTabRefresh(id string, min int, disabled bool, test string) {
	if min < 0 {
		min = 0
	}
	state.mu.Lock()
	t := tabLocked(id)
	if t != nil {
		t.RefreshMin, t.RefreshDisabled, t.AutoRefreshTest = min, disabled, cleanRefreshTest(test)
	}
	state.mu.Unlock()
	if t == nil {
		return
	}
	broadcastTabs()
	saveTabs()
}

// Reload re-fetches the ACTIVE tab's sources (1.10 handleReload): main →
// fetchAndInit; a tab with sources → fetchTab; a paste-only tab → reset
// stale ping/speed results so they get re-tested.
func Reload(tabID string) {
	state.mu.RLock()
	if tabID == "" {
		tabID = state.activeTab
	}
	t := tabLocked(tabID)
	if t == nil {
		state.mu.RUnlock()
		return
	}
	hasSource := len(t.SourceURLs) > 0 || len(t.SourceFiles) > 0 || t.gitHubReady()
	state.mu.RUnlock()

	// Stop an in-flight ping/speed run IMMEDIATELY — but ONLY if it's testing
	// THIS tab (tests are global, one at a time across all tabs).
	cancelTestsOnTab(tabID)
	// Briefly mark the tab cancelled so any bulk loop bound to THIS tab bails
	// before we re-broadcast the fresh list.
	state.mu.Lock()
	state.cancelledTabs[tabID] = true
	state.mu.Unlock()
	go func() {
		time.Sleep(300 * time.Millisecond)
		state.mu.Lock()
		delete(state.cancelledTabs, tabID)
		state.mu.Unlock()
	}()

	if tabID == "main" {
		go func() {
			// Let the cancelled tests' in-flight remainder finish BEFORE the fetch
			// replaces the entries, or their late results stamp the fresh list
			// (same tab + idx, different configs).
			waitTestsDrained(tabID, 30*time.Second)
			fetchAndInit()
		}()
	} else if hasSource {
		go func() {
			state.broadcast(SSEEvent{Type: "loading", Payload: nil, Tab: tabID})
			waitTestsDrained(tabID, 30*time.Second) // see above
			fetchTab(tabID, fetchAsked)
		}()
	} else {
		// No URL: reset all test results for this tab (memory + store).
		go func() {
			waitTestsDrained(tabID, 30*time.Second) // late results would undo the reset
			resetTabResultsMem(tabID)
			loadedSignal(tabID)
			// And re-test, exactly as the two branches above end up doing through
			// fetchAndInit / fetchTab. Without this a paste-only tab in the
			// candidate pool came out of a RELOAD with every row cleared to
			// "pending" and nothing to ever fill them back in: AUTO then ranked on
			// data that had just been deleted. The tab having no source to re-fetch
			// is not a reason for it to be the one tab a reload leaves untested.
			autoPingAfterRefresh(tabID)
		}()
	}
}
