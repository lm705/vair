package core

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"vair/internal/exclude"
	"vair/internal/link"
	"vair/internal/subscription"

	"vair/internal/netprobe"
)

// sourceHTTPClient is the client used to fetch subscription sources. When a
// PROXY connection is live it routes the fetch THROUGH that proxy, so a source
// URL blocked on the bare link still loads once you're connected (the 1.10
// behaviour that only worked in TUN mode, where the system-wide tunnel already
// carries everything). TUN needs nothing extra here for the same reason; an idle
// or proxy-less state fetches directly.
//
// The dedicated source-fetch inbound is preferred: its traffic is PINNED to the
// proxy outbound, so the refresh rides the tunnel in every routing mode
// (through the regular port the RU modes can route a subscription host direct
// — dead on a censored network). See ownHTTPClient.
func sourceHTTPClient(timeout time.Duration) *http.Client {
	return ownHTTPClient(timeout)
}

// ─────────────────────────── config sources ─────────────────────

// SourceDef is one configured source of configurations: a URL, a local file, or
// a private GitHub repository.
type SourceDef struct {
	URL   string
	Group string
}

var sourceDefs = []SourceDef{
	{"https://raw.githubusercontent.com/lm705/vair/refs/heads/main/vless_alive.txt", ""},
	{"https://raw.githack.com/lm705/vair/main/vless_alive.txt", ""}, // fallback
}

func fetchAndInit() { fetchAndInitSilent(false) }

// fetchAndInitSilent (re)loads the SOURCES tab. When silent (an auto-refresh
// background refresh where main already shows its persisted configs), it does
// NOT set the fetching flag or emit "loading" — so the already-visible list
// isn't blanked by a spinner while it re-downloads.
func fetchAndInitSilent(silent bool) {
	if silent {
		fetchSources(fetchScheduled)
	} else {
		fetchSources(fetchAsked)
	}
}

// refreshSourcesDeferred is the SOURCES refresh that waited for the first
// session, so that it goes through the tunnel. It is the program's own errand,
// run because a connection came up, and it used to behave like RELOAD: every
// ping and speed on the tab was cleared, AUTO (when on) tested the tab again,
// and when the list could not be fetched — a server that does not reach GitHub
// is enough — "Source unavailable" came up as well. Now:
//   - a configuration that is still in the list keeps its results; only the new
//     ones are untested, and the tab is tested again only when the list changed;
//   - a failure changes nothing and shows nothing (a line in the log): the list
//     and its results stay, and the next session tries again.
//
// A test of the tab that is under way is let finish: its results are among those
// that stay.
func refreshSourcesDeferred() {
	waitTests(testTurn, overTab("main"))
	fetchSources(fetchDeferred)
}

func fetchSources(kind fetchKind) {
	silent := kind != fetchAsked
	run := beginFetch("main", kind)
	if run == nil {
		return // one is under way
	}
	defer run.end()

	settingsMu.RLock()
	sourcesEnabled := appSettings.SourcesEnabled
	settingsMu.RUnlock()

	if !sourcesEnabled {
		setRows("main", nil)
		loadedSignal("main")
		dbPersist("main")
		return
	}

	// Non-silent only: tag main as loading so the spinner shows if the user
	// switches to it before the fetch finishes.
	if !silent {
		state.broadcast(SSEEvent{Type: "loading", Payload: nil, Tab: "main"})
	}
	var raws []string
	var subs []subscription.Meta

	// Fetch from sources (with fallback — only skip rest if vless configs were received)
	// failed records why a source didn't yield configs. The built-in sources are
	// a primary + fallbacks, so a failure here isn't necessarily fatal — but when
	// they ALL fail these records are the only explanation the user gets (the
	// toast and the SOURCES settings modal read them), and previously they were
	// dropped, leaving a bare "source unavailable" with no reason.
	var failed []subscription.Meta
	prevSubs := tabSubs("main")
	for _, src := range sourceDefs {
		lines, meta, err := fetchURLMeta(src.URL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "⚠  fetch %s: %s\n", subscription.ForLog(src.URL), subscription.ErrText(err))
			failed = append(failed, failedMeta(prevSubs, src.URL, netprobe.Short(subscription.ErrText(err))))
			continue
		}
		if len(lines) == 0 {
			fmt.Fprintf(os.Stderr, "⚠  fetch %s: no configurations in the answer\n", subscription.ForLog(src.URL))
			failed = append(failed, failedMeta(prevSubs, src.URL, noConfigsFound))
			continue
		}
		if meta != nil { // metadata of the source we actually use (others are fallbacks)
			subs = append(subs, *meta)
		}
		raws = append(raws, lines...)
		fmt.Printf("ℹ  fetched %d lines from %s\n", len(lines), subscription.ForLog(src.URL))
		break
	}

	// If nothing fetched, keep the existing entries — but still treat this as a
	// refresh (clear the stale test results, report the failure and re-run the
	// pool test), exactly like the user-tab path in fetchTab. See the comment
	// there for why: a successful fetch wipes ping/speed by rebuilding the
	// entries, so skipping that on failure made RELOAD look like a no-op and left
	// AUTO ranking by hours-old numbers.
	if len(raws) == 0 {
		// Every source failed, so `failed` holds the reasons.
		var errs []string
		for _, s := range failed {
			if s.Error != "" {
				errs = append(errs, s.Error)
			}
		}
		if kind == fetchDeferred {
			vlog("warn", "SOURCES: the refresh after connecting failed (%s) — configs and results kept, the next session tries again",
				strings.Join(errs, "; "))
			sourcesDeferred.Store(true)
			return
		}
		vlog("warn", "SOURCES: source unreachable (%s) — configs kept, test results cleared",
			strings.Join(errs, "; "))
		resetTabResultsMem("main")
		// Persist the per-source errors so the SOURCES settings modal shows them
		// (the tab keeps its configs, so these records are the only trace).
		run.commit(func(t *Tab) { t.Subs = failed })
		run.end()
		broadcastTabs()
		loadedSignal("main") // keep existing rows; client re-fetches its window
		// AFTER loadedSignal — see the note in fetchTab.
		sourceError("main", errs, false)
		go testAfterRefresh("main", kind == fetchScheduled)
		return
	}

	// The Sources exclude filter is NOT applied here anymore — it's a VIEW filter
	// (memWindow hides matching configs on read), so every config is kept and
	// toggling the filter re-filters instantly with no re-fetch.

	// Deduplicate by body. Two configs that connect to the same server
	// (same uuid@host:port?params) are functionally identical regardless
	// of the name fragment, so we collapse them. Sources doesn't expose a
	// toggle for this — it's always on. Non-Sources tabs handle dedup as
	// a client-side view filter (see matches() in the JS) which the user
	// can toggle without losing data.
	seen := make(map[string]bool, len(raws))
	var deduped []string
	for _, r := range raws {
		if strings.TrimSpace(r) == "" {
			continue
		}
		key := link.DedupKey(r) // canonical identity, not the literal body
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, r)
	}

	entries := make([]*ConfigEntry, 0, len(deduped))
	for _, raw := range deduped {
		entries = append(entries, newEntry(raw))
	}
	// Rename duplicate display names so each config is uniquely addressable
	// in the UI (applies to every tab, including Sources).
	disambiguateNames(entries)
	number(entries)
	if kind == fetchDeferred {
		keepMeasured("main", entries)
	}
	old := loadTabEntries("main")
	// The sources' own word about themselves goes with the list (none, when no
	// source had any).
	done := run.commit(func(t *Tab) {
		t.Subs = subs
		state.tabEntries["main"] = entries
	})
	if !done {
		return
	}
	stopTests(overTab("main")) // of the rows that were there
	memInvalidate("main")
	run.end()
	loadedSignal("main") // the window asks for its rows again
	added := broadcastReloadDelta("main", old, entries)
	broadcastTabs()
	dbPersist("main")
	saveTabs()
	// The rows are new and have no results. The deferred refresh kept them, so
	// the same list has nothing new to test.
	if kind != fetchDeferred || added > 0 {
		go testAfterRefresh("main", kind == fetchScheduled)
	}
	// Big subscription parses leave Go's heap allocated — nudge the runtime
	// to release it back to the OS so memory usage doesn't appear to grow
	// after every reload. See the matching call in fetchTab.
	debug.FreeOSMemory()
}

// failedMeta is the record of a source that did not load this time. It keeps
// what the source said about itself the last time it did — its title, traffic,
// expiry — with the error added: the configurations from that fetch stay in
// the tab, and the description above the table used to vanish while they were
// still there.
func failedMeta(prev []subscription.Meta, url, errText string) subscription.Meta {
	for _, p := range prev {
		if p.URL == url {
			p.Error = errText
			return p
		}
	}
	return subscription.Meta{URL: url, Error: errText}
}

// tabSubs is a copy of a tab's current source records.
func tabSubs(tabID string) []subscription.Meta {
	state.mu.RLock()
	defer state.mu.RUnlock()
	for _, t := range state.tabs {
		if t.ID == tabID {
			return append([]subscription.Meta(nil), t.Subs...)
		}
	}
	return nil
}

// subFetchUserAgent is sent on every subscription fetch. Some panels / hosts
// reject the Go default "Go-http-client" UA with 403 as an anti-bot measure and
// only answer a "real" client. Our own "Vair/<version>" passes that and, being
// unknown to panels, gets the plain URI / base64 list rather than one of the
// YAML or JSON variants we don't parse. No host is special-cased; we don't
// impersonate another product.
const subFetchUserAgent = "Vair/" + appVersion

// fetchURLMeta asks a source for its configurations, through the proxy when
// connected.
func fetchURLMeta(u string) ([]string, *subscription.Meta, error) {
	return subscription.Fetch(context.Background(), sourceHTTPClient(0), u, subFetchUserAgent)
}

var githubAPI = "https://api.github.com"

// githubContentsURL is the Contents API address of a file. Each part is
// escaped: a space, "#" or "?" in a file name cut the request off there and
// asked GitHub for something else.
func githubContentsURL(owner, repo, file string) string {
	parts := strings.Split(file, "/")
	for i, p := range parts {
		parts[i] = neturl.PathEscape(p)
	}
	return githubAPI + "/repos/" + neturl.PathEscape(owner) + "/" + neturl.PathEscape(repo) +
		"/contents/" + strings.Join(parts, "/")
}

// fetchGitHubPATContent is what a file of a (typically private) GitHub
// repository holds, read through the Contents API with a personal access token.
//
// The file itself is asked for (the raw media type). The API's usual answer
// carries it in base64 inside JSON, and for a file over 1 MB, some four thousand
// configurations, leaves it out: such a list loaded as an empty one.
func fetchGitHubPATContent(owner, repo, file, pat string) ([]string, error) {
	owner = strings.TrimSpace(owner)
	repo = strings.TrimSpace(repo)
	file = strings.TrimLeft(strings.TrimSpace(file), "/")
	pat = strings.TrimSpace(pat)
	if owner == "" || repo == "" || file == "" || pat == "" {
		return nil, fmt.Errorf("incomplete GitHub config")
	}
	text, _, err := subscription.Read(context.Background(), sourceHTTPClient(0), githubContentsURL(owner, repo, file), map[string]string{
		"Authorization":        "Bearer " + pat,
		"Accept":               "application/vnd.github.raw+json",
		"X-GitHub-Api-Version": "2022-11-28",
	})
	var status subscription.Status
	if errors.As(err, &status) {
		return nil, fmt.Errorf("GitHub API: %d %s", status, http.StatusText(int(status)))
	}
	if err != nil {
		return nil, err
	}
	return subscription.Links(text), nil
}

// parseConfigLines parses node URLs from a single in-memory text blob. Used for
// URL responses and pasted text — kept around as a convenience wrapper over
// parseConfigReader. A whole-blob base64 paste (a subscription body) is decoded
// first.
func parseConfigLines(text string) []*ConfigEntry {
	return parseConfigReader(strings.NewReader(subscription.Text(text)))
}

// parseConfigFile streams a file from disk a line at a time. This is the
// path that matters for big files: a 980 MB subscription dump is processed
// without ever holding more than one line in memory. The returned entries
// each own a fresh Raw string (no substring-sharing with the file content),
// so they don't pin the file's bytes alive after parsing.
func parseConfigFile(path string) ([]*ConfigEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// A JSON file — an exported xray or sing-box configuration, or an array of
	// them — is one document, not lines: it is read whole and handed to the
	// same conversion a paste gets. JSON files that size are never large.
	// So is a Clash file (a YAML document with a "proxies:" list), which can
	// carry a long head of settings before the list and is recognised by those.
	// A subscription saved to a file in base64 is one text as well.
	r := bufio.NewReaderSize(f, 64<<10)
	if head, _ := r.Peek(32 << 10); isJSONStart(head) || link.LooksLikeClashHead(head, path) || isBase64(head) {
		data, err := io.ReadAll(io.LimitReader(r, 64<<20))
		if err != nil {
			return nil, err
		}
		return parseConfigLines(strings.TrimPrefix(string(data), "\ufeff")), nil
	}
	return parseConfigReader(r), nil
}

// isBase64 reports whether a text's start could be base64: a link has a ":".
func isBase64(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte("\ufeff"))
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("+/-_=\r\n\t ", c) >= 0:
		default:
			return false
		}
	}
	return len(b) > 0
}

// isJSONStart reports whether a text begins, after whitespace and a byte-order
// mark, with the start of a JSON object or array.
func isJSONStart(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	b = bytes.TrimLeft(b, " \t\r\n")
	return len(b) > 0 && (b[0] == '{' || b[0] == '[')
}

// internLow returns a shared (static) backing string for the known
// low-cardinality transport / security / protocol values, so the thousands of
// configs that repeat "tcp" / "reality" / "vless" all point at ONE string
// instead of each carrying a freshly-parsed copy. This trims memory and, more
// importantly, the allocation churn while parsing a huge list (which is what
// inflated the heap peak). Unknown values pass through unchanged. Lock-free and
// bounded — no map, no growth, no behaviour change (the strings are equal).
func internLow(s string) string {
	switch s {
	case "tcp":
		return "tcp"
	case "ws":
		return "ws"
	case "grpc":
		return "grpc"
	case "h2":
		return "h2"
	case "http":
		return "http"
	case "httpupgrade":
		return "httpupgrade"
	case "splithttp":
		return "splithttp"
	case "xhttp":
		return "xhttp"
	case "kcp":
		return "kcp"
	case "quic":
		return "quic"
	case "tls":
		return "tls"
	case "reality":
		return "reality"
	case "xtls":
		return "xtls"
	case "none":
		return "none"
	case "vless":
		return "vless"
	case "vmess":
		return "vmess"
	case "trojan":
		return "trojan"
	case "ss":
		return "ss"
	case "ss2022":
		return "ss2022"
	case "hysteria2":
		return "hysteria2"
	case "tuic":
		return "tuic"
	case "anytls":
		return "anytls"
	case "hysteria":
		return "hysteria"
	}
	return s
}

// parseConfigReader does the actual scanning. bufio.Scanner.Text() allocates
// a fresh string per line, so e.Raw doesn't share storage with anything
// upstream — that's the key fix for the "RAM doubles on every RELOAD"
// leak. The buffer cap is 4 MiB which comfortably handles the longest
// vless URLs (real ones are typically < 4 KiB).
func parseConfigReader(r io.Reader) []*ConfigEntry {
	var entries []*ConfigEntry
	// NOTE: deliberately no de-duplication here. Dedup is a per-tab setting
	// ("delete" removes body-dupes server-side via dedupByBody, "hide" is a
	// reversible JS view filter, "" keeps everything). Collapsing duplicate
	// lines at parse time would silently drop configs even with dedup OFF —
	// e.g. pasting 1900 lines and only 1000 surviving. Keep every line; let
	// the tab's DedupMode decide.
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lines := 0
	for scanner.Scan() {
		lines++
		line := scanner.Text()
		if lines == 1 {
			line = strings.TrimPrefix(line, "\ufeff") // Notepad puts it there
		}
		line = strings.TrimSpace(line)
		// One line may hold several configs glued together without whitespace
		// (e.g. "ss://…#namevmess://…ss://…"); link.SplitConfigURLs returns each one.
		for _, cfg := range link.SplitConfigURLs(line) {
			entries = append(entries, newEntry(cfg))
		}
	}
	if err := scanner.Err(); err != nil {
		vlog("warning", "a list was read only as far as its line %d: %v", lines+1, err)
	}
	for i, e := range entries {
		e.Index = i
	}
	return entries
}

// dedupByBody removes duplicates — entries with the same canonical identity
// (link.DedupKey) — keeping one of each, in input order. The one kept is the first
// copy the tab's exclude filter shows; only when every copy is hidden, the
// first of them. Keeping the first in input order whatever the filter said
// deleted the copy on screen whenever a hidden twin came before it: a server
// the user could see vanished, and the one kept was one they could not.
// Used by tabs in DedupMode "delete"; "hide" reaches the same set in the
// windowed read, which applies the filter before it drops duplicates.
func dedupByBody(entries []*ConfigEntry, exclude []string) []*ConfigEntry {
	if len(entries) <= 1 {
		return entries
	}
	keys := make([]string, len(entries))
	keep := make(map[string]*ConfigEntry, len(entries))
	keptHidden := make(map[string]bool, len(entries))
	for i, e := range entries {
		raw := e.snap().Raw
		if strings.TrimSpace(raw) == "" {
			continue
		}
		key := link.DedupKey(raw) // canonical identity, not the literal body
		keys[i] = key
		if _, ok := keep[key]; !ok {
			keep[key] = e
			keptHidden[key] = hiddenByExclude(e, exclude)
		} else if keptHidden[key] && !hiddenByExclude(e, exclude) {
			keep[key] = e
			keptHidden[key] = false
		}
	}
	out := make([]*ConfigEntry, 0, len(keep))
	for i, e := range entries {
		if keys[i] != "" && keep[keys[i]] == e {
			out = append(out, e)
		}
	}
	return out
}

// hiddenByExclude reports whether a tab's exclude rules hide this config — the
// test the windowed read applies (memWindow).
func hiddenByExclude(e *ConfigEntry, rules []string) bool {
	if len(rules) == 0 {
		return false
	}
	e.mu.Lock()
	name, kind, host, network, security := e.Name, e.Protocol, e.Host, e.Network, e.Security
	e.mu.Unlock()
	return exclude.Hides(name, kind, host, network, security, rules)
}

// broadcastReloadDelta tells the interface how a reload changed a tab: "+N −M",
// and which rows are new. Nothing on the first load, which has nothing to be
// compared with. Returns how many are new.
func broadcastReloadDelta(tabID string, old, now []*ConfigEntry) (added int) {
	if len(old) == 0 {
		return 0
	}
	was := make(map[string]bool, len(old))
	for _, e := range old {
		was[e.snap().Raw] = true
	}
	is := make(map[string]bool, len(now))
	// The window flashes the new rows when they scroll into view. Capped so a
	// huge reload doesn't bloat the event; the count stays exact regardless.
	var idx []int
	for _, e := range now {
		r := e.snap()
		if !was[r.Raw] {
			if !is[r.Raw] {
				added++
			}
			if len(idx) < flashIdxCap {
				idx = append(idx, r.Index)
			}
		}
		is[r.Raw] = true
	}
	removed := 0
	for raw := range was {
		if !is[raw] {
			removed++
		}
	}
	if added > 0 || removed > 0 {
		state.broadcast(SSEEvent{Type: "reload_delta", Payload: map[string]interface{}{"added": added, "removed": removed, "idx": idx}, Tab: tabID})
	}
	return added
}

const flashIdxCap = 20000

// keepMeasured gives each freshly fetched entry the results of the entry it
// replaces — the same server, by link.DedupKey, so a name the list renamed does not
// lose them. Only finished results are carried: a test still running holds the
// old entry and would never finish the new one, which would stay "testing".
// Returns how many entries kept something.
func keepMeasured(tabID string, entries []*ConfigEntry) int {
	state.mu.RLock()
	old := state.tabEntries[tabID]
	state.mu.RUnlock()
	if len(old) == 0 {
		return 0
	}
	type measured struct {
		pingSt  Status
		delay   int64
		pingErr string
		speedSt Status
		mbps    float64
		speedEr string
	}
	byKey := make(map[string]measured, len(old))
	for _, e := range old {
		e.mu.Lock()
		byKey[link.DedupKey(e.Raw)] = measured{e.PingStatus, e.Delay, e.PingErr, e.SpeedStatus, e.SpeedMBps, e.SpeedErr}
		e.mu.Unlock()
	}
	n := 0
	for _, e := range entries {
		m, ok := byKey[link.DedupKey(e.Raw)]
		if !ok {
			continue
		}
		kept := false
		if m.pingSt == StatusOK || m.pingSt == StatusFailed {
			e.PingStatus, e.Delay, e.PingErr = m.pingSt, m.delay, m.pingErr
			kept = true
		}
		if m.speedSt == StatusOK || m.speedSt == StatusFailed || m.speedSt == StatusSkipped {
			e.SpeedStatus, e.SpeedMBps, e.SpeedErr = m.speedSt, m.mbps, m.speedEr
			kept = true
		}
		if kept {
			n++
		}
	}
	return n
}

// applyDeleteDedupInPlace removes the duplicates from a tab's list as it is, when
// the user switches its deduplication to "delete". Names stay as they are:
// making them unique once more would give "USA - 1 - 1".
func applyDeleteDedupInPlace(tabID string) {
	entries := loadTabEntries(tabID)
	exclude := tabExcludeFilter(tabID)
	gone := make(map[*ConfigEntry]bool)
	for _, e := range entries {
		gone[e] = true
	}
	for _, e := range dedupByBody(entries, exclude) {
		delete(gone, e)
	}
	// Undoable like any delete from the table: on a tab of its own the removed
	// copies exist nowhere else.
	removed := removeRows(tabID, gone)
	if removed == 0 {
		return
	}
	loadedSignal(tabID)
	// Report how many duplicates were dropped (the toast, with Undo) —
	// otherwise a delete-dedup silently shrinks the list. The copies the
	// exclude filter hides are counted apart: they leave nothing on screen,
	// and counting them with the rest announced "25 removed" over a list
	// that had lost one row.
	hidden := 0
	for e := range gone {
		if hiddenByExclude(e, exclude) {
			hidden++
		}
	}
	state.broadcast(SSEEvent{Type: "reload_delta", Payload: map[string]interface{}{"added": 0, "removed": removed - hidden, "hidden": hidden, "undo": true}, Tab: tabID})
}

// disambiguateNames walks the entries in the given order. The first
// occurrence of any name is kept verbatim; for every subsequent occurrence
// the name gets a " - N" suffix where N starts at 1 and increments. If a
// candidate suffix collides with another entry already taken, we skip
// further to find a free one — handles inputs like ["USA","USA - 1","USA"]
// where naive numbering would collide.
//
// Applied globally to every tab: this is what makes long source dumps with
// many "🇺🇸 USA" entries individually addressable in the UI. We also
// rewrite e.Raw's fragment so the disambiguated name is what ends up on
// the clipboard when the row is copied.
func disambiguateNames(entries []*ConfigEntry) {
	if len(entries) == 0 {
		return
	}
	taken := make(map[string]int, len(entries))
	for _, e := range entries {
		if e == nil {
			continue
		}
		base := e.Name
		if taken[base] == 0 {
			taken[base] = 1
			continue
		}
		// Find first free "base - N".
		for n := taken[base]; ; n++ {
			cand := fmt.Sprintf("%s - %d", base, n)
			if taken[cand] == 0 {
				e.Name = cand
				e.Raw = link.SetNodeName(e.Raw, cand)
				taken[cand] = 1
				taken[base] = n + 1
				break
			}
		}
	}
}
