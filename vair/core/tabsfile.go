package core

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"vair/internal/osutil"
	"vair/internal/subscription"
)

// The tab list on disk: data/tabs.json. It holds what the user set up — names,
// sources, filters — and not the configurations, which are in configs.db.

type persistedTab struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	SourceURL       string    `json:"source_url,omitempty"`
	SourceURLs      []string  `json:"source_urls,omitempty"`
	SourceDisabled  []string  `json:"source_disabled,omitempty"`
	SourceFiles     []TabFile `json:"source_files,omitempty"`
	RefreshMin      int       `json:"refresh_min,omitempty"`
	ExcludeFilter   []string  `json:"exclude_filter,omitempty"`
	ExcludeDisabled bool      `json:"exclude_disabled,omitempty"`
	RefreshDisabled bool      `json:"refresh_disabled,omitempty"`
	// Two fields cover the migration: old builds wrote `dedup: true` for
	// what's now `dedup_mode: "hide"`. loadTabs picks DedupMode if set,
	// otherwise upgrades the legacy bool.
	Dedup           bool                `json:"dedup,omitempty"`
	DedupMode       string              `json:"dedup_mode,omitempty"`
	AutoRefreshTest string              `json:"auto_refresh_test,omitempty"`
	Subs            []subscription.Meta `json:"subs,omitempty"`
	Sub             *subscription.Meta  `json:"sub,omitempty"` // legacy single-sub form; migrated on load
	Configs         []string            `json:"configs,omitempty"`
	// GitHub private-repo import (see Tab).
	GitHubEnabled bool   `json:"github_enabled,omitempty"`
	GitHubOwner   string `json:"github_owner,omitempty"`
	GitHubRepo    string `json:"github_repo,omitempty"`
	GitHubFile    string `json:"github_file,omitempty"`
	GitHubPAT     string `json:"github_pat,omitempty"`
	// SourceLoaded (see Tab). Absent in files written before it existed: a tab
	// with sources is then taken to hold what they loaded.
	SourceLoaded *bool `json:"source_loaded,omitempty"`
}
type persistedData struct {
	Tabs []persistedTab `json:"tabs"`
	// Deleting lists tabs deleted whose rows are still being removed from the
	// database. A start that finds one removes the rows; it used to take them
	// for a tab whose settings had been lost and bring them back as
	// "Recovered N" — configurations the user had deleted.
	Deleting []string `json:"deleting,omitempty"`
}

// pendingTabDeletes is that list in memory.
var pendingTabDeletes = struct {
	sync.Mutex
	ids map[string]bool
}{ids: map[string]bool{}}

func markTabDeleting(id string, on bool) {
	pendingTabDeletes.Lock()
	if on {
		pendingTabDeletes.ids[id] = true
	} else {
		delete(pendingTabDeletes.ids, id)
	}
	pendingTabDeletes.Unlock()
}

func tabsBeingDeleted() []string {
	pendingTabDeletes.Lock()
	defer pendingTabDeletes.Unlock()
	out := make([]string, 0, len(pendingTabDeletes.ids))
	for id := range pendingTabDeletes.ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// subsOf returns a persisted tab's subscription metadata, migrating the legacy
// single `sub` field to the new `subs` list when an old tabs.json is loaded.
func (pt persistedTab) subsOf() []subscription.Meta {
	if len(pt.Subs) > 0 {
		return pt.Subs
	}
	if pt.Sub != nil {
		return []subscription.Meta{*pt.Sub}
	}
	return nil
}

// persistTab is a tab as tabs.json and an exported file hold it.
func persistTab(t Tab) persistedTab {
	loaded := t.SourceLoaded
	pt := persistedTab{
		ID: t.ID, Name: t.Name,
		SourceURLs: t.SourceURLs, SourceDisabled: t.SourceDisabled, SourceFiles: t.SourceFiles,
		RefreshMin: t.RefreshMin, RefreshDisabled: t.RefreshDisabled, AutoRefreshTest: t.AutoRefreshTest,
		ExcludeFilter: t.ExcludeFilter, ExcludeDisabled: t.ExcludeDisabled, DedupMode: t.DedupMode,
		Subs:          t.Subs,
		GitHubEnabled: t.GitHubEnabled, GitHubOwner: t.GitHubOwner,
		GitHubRepo: t.GitHubRepo, GitHubFile: t.GitHubFile, GitHubPAT: t.GitHubPAT,
		SourceLoaded: &loaded,
	}
	if len(t.SourceURLs) == 1 {
		pt.SourceURL = t.SourceURLs[0]
	}
	return pt
}

// tab is the way back.
func (pt persistedTab) tab() Tab {
	urls := pt.SourceURLs
	if len(urls) == 0 && pt.SourceURL != "" {
		urls = []string{pt.SourceURL}
	}
	mode := pt.DedupMode
	if mode == "" && pt.Dedup {
		mode = "hide"
	}
	t := Tab{
		ID: pt.ID, Name: pt.Name, Closable: true,
		SourceURLs: urls, SourceDisabled: pt.SourceDisabled, SourceFiles: pt.SourceFiles,
		RefreshMin: pt.RefreshMin, RefreshDisabled: pt.RefreshDisabled, AutoRefreshTest: pt.AutoRefreshTest,
		ExcludeFilter: pt.ExcludeFilter, ExcludeDisabled: pt.ExcludeDisabled, DedupMode: mode,
		Subs:          pt.subsOf(),
		GitHubEnabled: pt.GitHubEnabled, GitHubOwner: pt.GitHubOwner,
		GitHubRepo: pt.GitHubRepo, GitHubFile: pt.GitHubFile, GitHubPAT: pt.GitHubPAT,
	}
	if pt.SourceLoaded != nil {
		t.SourceLoaded = *pt.SourceLoaded
	} else {
		t.SourceLoaded = len(urls) > 0 || len(pt.SourceFiles) > 0 || t.gitHubReady()
	}
	return t
}

// tabsOf is the tab bar a list of saved tabs describes: SOURCES first, with the
// settings saved for it, then the user's tabs in their order.
func tabsOf(saved []persistedTab) []Tab {
	main := Tab{ID: "main", Name: "Sources", IsMain: true}
	tabs := []Tab{main}
	for _, pt := range saved {
		if pt.ID != "main" {
			tabs = append(tabs, pt.tab())
			continue
		}
		// Its sources are built in; what the user sets on it is not.
		tabs[0].ExcludeFilter, tabs[0].ExcludeDisabled = pt.ExcludeFilter, pt.ExcludeDisabled
		tabs[0].RefreshMin, tabs[0].RefreshDisabled = pt.RefreshMin, pt.RefreshDisabled
		tabs[0].AutoRefreshTest = pt.AutoRefreshTest
		tabs[0].Subs = pt.subsOf()
	}
	return tabs
}

// fixTabIDs gives a tab without an ID, or with one already taken, an ID of its
// own: everything a tab has — its rows, its place in the bar, what acts on it —
// is found by the ID, and two tabs with one showed and lost each other's.
// Vair writes no such file; an edited one can be.
func fixTabIDs(saved []persistedTab) {
	seen := map[string]bool{}
	for i := range saved {
		id := saved[i].ID
		if id == "" || seen[id] {
			id = fmt.Sprintf("tab-%d-%d", i+1, time.Now().UnixMilli())
			for seen[id] {
				id += "-2"
			}
			saved[i].ID = id
		}
		seen[id] = true
	}
}

// switchOffNetworkFiles switches off the source files of imported tabs that are
// on another computer, and says how many. To read one Windows signs in there by
// itself, with the user's name and an answer made from the password, which can
// be guessed from it: a file imported from someone else must not have that done
// to a server of their choosing. The user switches
// them on in the tab's settings.
func switchOffNetworkFiles(saved []persistedTab) (n int) {
	for i := range saved {
		files := slices.Clone(saved[i].SourceFiles)
		for j := range files {
			if osutil.NetworkPath(files[j].Path) && !files[j].Disabled {
				files[j].Disabled = true
				n++
			}
		}
		saved[i].SourceFiles = files
	}
	return n
}

func saveTabs() {
	tabsFile.save(func() ([]byte, error) {
		pd := persistedData{Deleting: tabsBeingDeleted()}
		state.mu.RLock()
		defer state.mu.RUnlock()
		for _, t := range state.tabs {
			pd.Tabs = append(pd.Tabs, persistTab(t))
		}
		return json.MarshalIndent(pd, "", "  ")
	})
}

// loadTabs reads tabs.json into state.tabs. With no file, or none that can be
// read, the list stays SOURCES alone; the tabs whose configurations are in the
// database come back after it (recoverOrphanTabs).
func loadTabs() {
	var pd persistedData
	found := tabsFile.load(func(data []byte) error {
		var got persistedData
		if err := json.Unmarshal(data, &got); err != nil {
			return err
		}
		pd = got
		return nil
	})
	if found != stateRead && found != stateFromBackup {
		return
	}
	for _, id := range pd.Deleting {
		markTabDeleting(id, true)
	}
	fixTabIDs(pd.Tabs)
	state.mu.Lock()
	state.tabs = tabsOf(pd.Tabs)
	state.mu.Unlock()
	// Files of the first versions hold the configurations as well: they go to
	// the database, once, when it has none for the tab.
	for _, pt := range pd.Tabs {
		if len(pt.Configs) > 0 && pt.ID != "main" && store != nil {
			if n, _ := store.Count(pt.ID); n == 0 {
				store.writeEntries(pt.ID, parseConfigLines(strings.Join(pt.Configs, "\n"))) //nolint:errcheck
			}
		}
	}
}
