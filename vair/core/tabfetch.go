package core

import (
	"fmt"
	"hash/fnv"
	"os"
	"runtime/debug"
	"strings"

	"vair/internal/link"
	"vair/internal/subscription"
)

// Loading what a tab's sources hold: its links, its files and its GitHub
// import. The built-in list has a fetch of its own (fetchSources, fetch.go),
// under the same rules about which fetch counts.

// fetchKind is who asked for a fetch, which decides what it may do to the list
// on screen.
type fetchKind int

const (
	// fetchAsked: RELOAD, a change of the sources, an empty SOURCES at start.
	// With the spinner.
	fetchAsked fetchKind = iota
	// fetchScheduled: the tab's own refresh interval. Silent, otherwise as asked.
	fetchScheduled
	// fetchDeferred: the refresh of SOURCES put off at start until the first
	// session (afterSessionUp). Nobody asked for it, so it keeps what the user
	// measured and fails without a word; see refreshSourcesDeferred.
	fetchDeferred
)

// fetchRun is one fetch of a tab's sources. It takes as long as the sources do,
// and the tab goes on living meanwhile: its sources are edited, it is loaded
// anew, deleted. Only the last fetch started may change the tab, and only while
// it is there. An older one that finished late used to put back the sources
// the user had just removed, the rows of a list no longer in them, and the
// configurations of a deleted tab.
type fetchRun struct{ tab string }

// beginFetch makes a new fetch the tab's, and the one under way, if any, nobody's.
// Nil when the tab is gone, or when a fetch nobody asked for meets one that is
// already running.
func beginFetch(tabID string, kind fetchKind) *fetchRun {
	state.mu.Lock()
	defer state.mu.Unlock()
	if tabLocked(tabID) == nil || kind != fetchAsked && state.fetches[tabID] != nil {
		return nil
	}
	r := &fetchRun{tab: tabID}
	state.fetches[tabID] = r
	if kind == fetchAsked {
		state.fetching[tabID] = true
	}
	return r
}

// commit makes a change to the tab, unless this fetch is not the tab's any more.
func (r *fetchRun) commit(change func(t *Tab)) bool {
	state.mu.Lock()
	defer state.mu.Unlock()
	t := tabLocked(r.tab)
	if t == nil || state.fetches[r.tab] != r {
		return false
	}
	change(t)
	return true
}

func (r *fetchRun) end() {
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.fetches[r.tab] == r {
		dropFetchLocked(r.tab)
	}
}

// dropFetchLocked makes the fetch under way for a tab nobody's. Caller holds
// state.mu.
func dropFetchLocked(tabID string) {
	delete(state.fetches, tabID)
	delete(state.fetching, tabID)
}

// srcKey is what a tab's row remembers of the source it came from: a hash, since
// a subscription link repeated on a hundred thousand rows is twenty megabytes.
func srcKey(kind, addr string) int64 {
	h := fnv.New64a()
	h.Write([]byte(kind + "\x00" + addr))
	if k := int64(h.Sum64()); k != 0 {
		return k
	}
	return 1 // 0 is a row of no known source
}

// sourceLoad is what the sources of a tab gave.
type sourceLoad struct {
	// parts are the sources in the tab's order, the ones switched off left out.
	parts []sourcePart
	subs  []subscription.Meta
	files []TabFile
	ghErr string
	errs  []string // why each of the failed ones did
}

type sourcePart struct {
	key     int64
	entries []*ConfigEntry // none: the source failed
}

func (l *sourceLoad) add(key int64, entries []*ConfigEntry) {
	for _, e := range entries {
		e.Src = key
	}
	l.parts = append(l.parts, sourcePart{key, entries})
}

func (l *sourceLoad) loaded() bool {
	for _, p := range l.parts {
		if len(p.entries) > 0 {
			return true
		}
	}
	return false
}

const noConfigsFound = "no configs found"

// loadSources asks every source of the tab in turn.
func loadSources(t Tab) *sourceLoad {
	l := &sourceLoad{}
	for _, u := range t.SourceURLs {
		if strInSlice(u, t.SourceDisabled) {
			continue
		}
		entries, meta := loadURLSource(t, u)
		if meta.Error != "" {
			l.errs = append(l.errs, meta.Error)
		}
		l.subs = append(l.subs, meta)
		l.add(srcKey("url", u), entries)
	}
	// Each file is read fresh from its path, line by line, so peak memory is one
	// line even for a list of several hundred megabytes.
	for _, f := range t.SourceFiles {
		if f.Path == "" || f.Disabled {
			l.files = append(l.files, f)
			continue
		}
		if info, err := os.Stat(f.Path); err == nil {
			f.Size, f.Mtime = info.Size(), info.ModTime().Unix()
		}
		entries, err := parseConfigFile(f.Path)
		switch {
		case err != nil:
			entries, f.Error = nil, fileErrText(err)
		case len(entries) == 0:
			f.Error = noConfigsFound
		default:
			f.Error = ""
		}
		if f.Error != "" {
			vlog("warning", "tab: file source %s did not load: %s", f.Name, f.Error)
			l.errs = append(l.errs, f.Name+": "+f.Error)
		}
		l.files = append(l.files, f)
		l.add(srcKey("file", f.Path), entries)
	}
	if t.gitHubReady() {
		lines, err := fetchGitHubPATContent(t.GitHubOwner, t.GitHubRepo, t.GitHubFile, t.GitHubPAT)
		entries := parseConfigLines(strings.Join(lines, "\n"))
		switch {
		case err != nil:
			l.ghErr = subscription.ErrText(err)
		case len(entries) == 0:
			l.ghErr = noConfigsFound
		default:
			vlog("info", "tab: imported %d config(s) from GitHub %s/%s", len(entries), t.GitHubOwner, t.GitHubRepo)
		}
		if l.ghErr != "" {
			vlog("warning", "tab: GitHub import failed (%s/%s): %s", t.GitHubOwner, t.GitHubRepo, l.ghErr)
			l.errs = append(l.errs, "GitHub: "+l.ghErr)
		}
		l.add(srcKey("github", t.GitHubOwner+"/"+t.GitHubRepo+"/"+t.GitHubFile), entries)
	}
	return l
}

// loadURLSource is one link: its configurations and its record for the tab's
// settings, which carries the reason when there are none.
func loadURLSource(t Tab, u string) ([]*ConfigEntry, subscription.Meta) {
	// Not a link at all: said in words, not as the HTTP client's "unsupported
	// protocol scheme".
	if !subscription.IsURL(u) {
		return nil, failedMeta(t.Subs, u, errNotALink)
	}
	lines, meta, err := fetchURLMeta(u)
	if err != nil {
		fmt.Fprintf(os.Stderr, "⚠ tab %s fetch %s: %s\n", t.ID, subscription.ForLog(u), subscription.ErrText(err))
		return nil, failedMeta(t.Subs, u, subscription.ErrText(err))
	}
	if len(lines) == 0 {
		return nil, failedMeta(t.Subs, u, noConfigsFound)
	}
	if meta == nil {
		meta = &subscription.Meta{URL: u, Count: len(lines)}
	}
	return parseConfigLines(strings.Join(lines, "\n")), *meta
}

// rows is the tab's new list: what loaded, in the order of the sources, and in
// the place of a source that did not, the configurations it gave the last time.
// They used to leave the tab as soon as another of its sources loaded.
func (l *sourceLoad) rows(old []*ConfigEntry) []*ConfigEntry {
	held := map[int64][]string{}
	for _, e := range old {
		r := e.snap()
		held[r.Src] = append(held[r.Src], r.Raw)
	}
	var out []*ConfigEntry
	failed := false
	for _, p := range l.parts {
		if len(p.entries) > 0 {
			out = append(out, p.entries...)
			continue
		}
		failed = true
		for _, raw := range held[p.key] {
			e := newEntry(raw)
			e.Src = p.key
			out = append(out, e)
		}
	}
	// Rows from before sources were noted: some of them may be the failed
	// source's, so all but the ones that have just loaded stay until every
	// source does.
	if unknown := held[0]; failed && len(unknown) > 0 {
		have := make(map[string]bool, len(out))
		for _, e := range out {
			have[link.DedupKey(e.Raw)] = true
		}
		for _, raw := range unknown {
			if !have[link.DedupKey(raw)] {
				out = append(out, newEntry(raw))
			}
		}
	}
	return out
}

// fetchTab loads a tab's sources and puts what they gave in place of its rows.
// False when it did not get to change the tab: another fetch took over, or the
// tab is gone.
func fetchTab(tabID string, kind fetchKind) bool {
	run := beginFetch(tabID, kind)
	if run == nil {
		return false
	}
	defer run.end()
	got := loadSources(TabDetail(tabID))

	// Why a source did not load goes to the tab whatever the outcome. Its files
	// may have been reordered or renamed meanwhile: only what this fetch learned
	// of them is taken.
	learned := func(t *Tab) {
		t.Subs, t.GitHubError = got.subs, got.ghErr
		t.SourceFiles = append([]TabFile(nil), t.SourceFiles...)
		for i := range t.SourceFiles {
			for _, f := range got.files {
				if f.Path == t.SourceFiles[i].Path {
					t.SourceFiles[i].Size, t.SourceFiles[i].Mtime, t.SourceFiles[i].Error = f.Size, f.Mtime, f.Error
				}
			}
		}
	}

	if !got.loaded() && len(got.parts) > 0 {
		// Every source failed (network, a bad link): the rows stay, and the
		// refresh is a refresh all the same. A successful one builds the rows
		// anew and so clears ping and speed; skipping that here left RELOAD
		// looking as if it did nothing, and AUTO ranking by hours-old numbers.
		if !run.commit(learned) {
			return false
		}
		vlog("warn", "tab %s: source unreachable — configs kept, test results cleared", tabID)
		resetTabResultsMem(tabID)
		run.end()
		broadcastTabs()
		loadedSignal(tabID)
		// AFTER loadedSignal: the UI clears a tab's error state when it loads, so
		// emitting this first would wipe the very error we're reporting.
		sourceError(tabID, got.errs, false)
		saveTabs()
		go testAfterRefresh(tabID, kind == fetchScheduled)
		return true
	}

	old := loadTabEntries(tabID)
	entries := got.rows(old)
	if TabDetail(tabID).DedupMode == "delete" { // as it is now, not when the fetch began
		entries = dedupByBody(entries, tabExcludeFilter(tabID))
	}
	// Each name once, so that every row can be told from the others.
	disambiguateNames(entries)
	number(entries)
	cleared := false
	done := run.commit(func(t *Tab) {
		learned(t)
		if len(got.parts) == 0 {
			// Every source is switched off: the rows go if they were the sources'.
			// A tab whose rows are its own keeps them (see Tab.SourceLoaded).
			if !t.SourceLoaded {
				return
			}
			cleared = true
		}
		t.SourceLoaded = !cleared
		state.tabEntries[tabID] = entries
	})
	if !done {
		return false
	}
	stopTests(overTab(tabID)) // of the rows that were there
	memInvalidate(tabID)
	// The rows are in memory and on screen: the tab is not loading any more,
	// whatever the disk still has to do.
	run.end()
	loadedSignal(tabID)
	broadcastTabs()
	if len(got.parts) > 0 {
		broadcastReloadDelta(tabID, old, entries)
		if len(got.errs) > 0 && kind == fetchAsked {
			sourceError(tabID, got.errs, true)
		}
	}
	if cleared || len(got.parts) > 0 {
		dbPersist(tabID)
	}
	saveTabs()
	if len(got.parts) > 0 {
		go testAfterRefresh(tabID, kind == fetchScheduled) // the rows are new and have no results
	}
	// Hint at returning the parse spike's memory to the OS right away.
	debug.FreeOSMemory()
	return true
}

// sourceError tells the interface that sources of a tab did not load. some:
// others did, and the tab is not empty for it.
func sourceError(tabID string, errs []string, some bool) {
	state.broadcast(SSEEvent{Type: "source_error", Payload: map[string]any{
		"tab": tabID, "errors": errs, "some": some,
	}, Tab: tabID})
}

// broadcastTabs tells every window that something about the tabs changed. Each
// asks for what it shows (TabService.List, Detail).
func broadcastTabs() { state.broadcast(SSEEvent{Type: "tabs_update"}) }

// errNotALink is a URL source that is not an http(s) link.
const errNotALink = "not a link — a source address starts with https://"

// fileErrText is why a file source did not load, in words the interface
// translates: the operating system's own message names the path and differs
// by system language.
func fileErrText(err error) string {
	switch {
	case os.IsNotExist(err):
		return "file not found"
	case os.IsPermission(err):
		return "no permission to read the file"
	}
	return "could not read the file: " + withoutPath(err)
}
