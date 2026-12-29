package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"vair/internal/dpi"
	"vair/internal/enginecfg"
	"vair/internal/osutil"
	"vair/internal/subscription"

	"vair/internal/killswitch"
)

// ─────────────────────────── types ───────────────────────────────

type Status string

const (
	StatusPending      Status = "pending"
	StatusTestingPing  Status = "testing_ping"
	StatusTestingSpeed Status = "testing_speed"
	StatusTestingExit  Status = "testing_exit"
	StatusOK           Status = "ok"
	StatusFailed       Status = "failed"
	StatusSkipped      Status = "skipped"
)

// EntryData is what a row of a tab holds: the server's link, the columns made
// of it and the results of its tests.
type EntryData struct {
	Index       int     `json:"index"`
	Raw         string  `json:"raw"`
	Name        string  `json:"name"`
	Host        string  `json:"host"`
	Port        int     `json:"port"`
	Network     string  `json:"network"`
	Security    string  `json:"security"`
	Protocol    string  `json:"protocol,omitempty"`
	PingStatus  Status  `json:"ping_status"`
	Delay       int64   `json:"delay"`
	PingErr     string  `json:"ping_err,omitempty"`
	SpeedStatus Status  `json:"speed_status"`
	SpeedMBps   float64 `json:"speed_mbps"`
	SpeedErr    string  `json:"speed_err,omitempty"`
	SpeedLive   float64 `json:"speed_live"`
	// The exit IP check (the row's IP button): the address the configuration
	// leaves from as the check IP service sees it, and its country. Kept for
	// the session only.
	ExitStatus  Status `json:"exit_status,omitempty"`
	ExitIP      string `json:"exit_ip,omitempty"`
	ExitCC      string `json:"exit_cc,omitempty"`
	ExitCountry string `json:"exit_country,omitempty"`
	ExitCity    string `json:"exit_city,omitempty"`
	ExitISP     string `json:"exit_isp,omitempty"`
	ExitErr     string `json:"exit_err,omitempty"`
	// Src is the tab's source the configuration came from (srcKey), 0 for one
	// that came from none or before sources were noted.
	Src int64 `json:"-"`
}

// ConfigEntry is a row in its tab. A test writes to it while the table, AUTO and
// the database read it, so it is read through snap. What names the row (Raw,
// Name, Index) changes with state.mu held as well: under that, it is read as is.
type ConfigEntry struct {
	mu sync.Mutex
	EntryData
	// The tests that write the results now (rowTest): one of the ping and the
	// speed, one of the exit IP.
	delayTest, exitTest *rowTest
}

func entryOf(d EntryData) *ConfigEntry { return &ConfigEntry{EntryData: d} }

// snap is the row as it is now.
func (e *ConfigEntry) snap() EntryData {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.EntryData
}

// ─────────────────────────── connection types ────────────────────

type ConnMode string
type ConnStatus string

const (
	ModeProxy ConnMode = "proxy"
	ModeTUN   ConnMode = "tun"
)
const (
	ConnIdle          ConnStatus = "idle"
	ConnConnecting    ConnStatus = "connecting"
	ConnConnected     ConnStatus = "connected"
	ConnDisconnecting ConnStatus = "disconnecting"
	ConnError         ConnStatus = "error"
)

type ConnState struct {
	Status    ConnStatus `json:"status"`
	Mode      ConnMode   `json:"mode"`
	EntryName string     `json:"entry_name"`
	ConnTab   string     `json:"conn_tab"`
	ConnRaw   string     `json:"conn_raw,omitempty"` // the link it was made from
	// ConnKey and ChainKeys are ConnRaw and ChainRaws as the rows' own keys
	// (Row.Key): how the window finds the connected row, in any tab. Derived.
	ConnKey   string   `json:"conn_key,omitempty"`
	ChainKeys []string `json:"chain_keys,omitempty"`
	HTTPPort  int      `json:"http_port,omitempty"`
	SOCKSPort int      `json:"socks_port,omitempty"`
	// SrcFetchPort is the engine's dedicated source-fetch inbound (proxy mode):
	// subscription refreshes connect here and are pinned to the proxy outbound,
	// so they always go through the tunnel regardless of the routing mode.
	// Internal — not exposed to the frontend. SrcFetchLogin is what it asks for.
	SrcFetchPort  int             `json:"-"`
	SrcFetchLogin enginecfg.Login `json:"-"`
	TUNIface      string          `json:"tun_iface,omitempty"`
	// SystemProxy reports whether the OS proxy setting currently points at this
	// connection. It is derived, not stored: the UI must not label a session
	// "system proxy" when the user turned that off, or when this desktop has no
	// backend to drive and sysproxy.Set failed with a warning nobody reads.
	SystemProxy bool      `json:"system_proxy"`
	StartedAt   time.Time `json:"started_at"`
	ErrMsg      string    `json:"error,omitempty"`
	UptimeSec   int64     `json:"uptime_sec"`
	// Chain is the ordered hop labels when the active connection is a multi-hop
	// chain (e.g. ["🇺🇸 USA","🇳🇱 NL"]). Empty for a normal single-node
	// connection. The conn-bar shows them as "A → B".
	Chain []string `json:"chain,omitempty"`
	// ChainRaws is the ordered hop raw URLs, parallel to Chain. Used by the UI to
	// highlight every hop row (matched by raw, since names can collide) and to
	// put the disconnect button on the exit hop only. Last element = exit.
	ChainRaws []string `json:"chain_raws,omitempty"`
	// Exit and ExitRaw are the permanent exit, when it was added to the servers above:
	// the last of them (connect_exit.go).
	Exit    string `json:"exit,omitempty"`
	ExitRaw string `json:"exit_raw,omitempty"`
	// Blocked reports that the firewall block is standing. It matters most when
	// nothing is connected: the machine has no way out and nothing else on
	// screen would explain why.
	Blocked bool `json:"blocked,omitempty"`
	// NoAnswer reports that the server of a live connection has stopped
	// answering — bytes leave and nothing comes back, and a probe confirmed it —
	// while nothing is set to act on that (no AUTO, no "Disconnect when the
	// server stops answering"). The connection is left up; the bar says what is
	// wrong with it.
	NoAnswer bool `json:"no_answer,omitempty"`
	// Checking is set while a session that has just come up is still being
	// asked whether anything goes through it (verifyCarriesTraffic). The bar
	// says so instead of "connected" until the answer is in: a dead server read
	// as connected, with an uptime, for up to twenty seconds.
	Checking bool `json:"checking,omitempty"`
	// Next is the server being tried while this one stays in use (handOver).
	Next string `json:"next_name,omitempty"`
	// Session tells this session from every other: what works for one in the
	// background asks whether it is still the one that is up (sessionStillOurs).
	Session uint64 `json:"-"`
	// AllRouted is whether this session sends everything through the tunnel:
	// "all traffic through VPN", with no own rules and no programs kept out.
	// The bar said "all traffic routed" in every routing mode.
	AllRouted bool `json:"all_routed,omitempty"`
	// RoutingMode is the routing mode this session was built with.
	RoutingMode string `json:"routing_mode,omitempty"`
	// Outdated is set when this session was made with other settings than the
	// ones of now, and a reconnect would apply them (outdated.go). The DPI
	// bypass turned on or off, or its sites changed, is such a change too: those
	// sites are routed around the VPN at connect, in every mode, a full tunnel
	// included (enginecfg singboxroute.go).
	Outdated bool `json:"outdated,omitempty"`
	// Gaps are the protections switched on that are not in force for this session.
	Gaps []ProtectionGap `json:"gaps,omitempty"`
}

type connManager struct {
	// actionMu serialises an entire connect / disconnect / failover
	// sequence. cm.mu (below) is only a short-lived field guard —
	// stopConnectionLocked releases it during the multi-second process
	// kill, so cm.mu alone does NOT prevent two connect flows from
	// double-spawning engines. Every full sequence (user connect, user
	// disconnect, supervisor failover) holds actionMu start-to-finish.
	// The auto-supervisor takes it via TryLock so a user action always
	// wins and the supervisor simply skips that tick.
	actionMu sync.Mutex
	mu       sync.Mutex
	state    ConnState
	// What the session that is up runs on; empty while there is none.
	sessionParts
	// The settings this session was actually built with, taken when the engine
	// was started. Nearly every setting applies from the NEXT connection, so
	// the dialog answers what will happen and this answers what is happening.
	// nil while idle.
	startedWith *sessionFacts
	// endCheck ends the check of a session that has just come up, with what it
	// broke on; nil while there is none (verifyCarriesTraffic).
	endCheck context.CancelCauseFunc
}

func newConnManager() *connManager {
	return &connManager{state: ConnState{Status: ConnIdle}}
}

func (cm *connManager) snap() ConnState {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	s := cm.state
	if s.Status == ConnConnected && !s.StartedAt.IsZero() {
		s.UptimeSec = int64(time.Since(s.StartedAt).Seconds())
	}
	if s.ConnRaw != "" {
		s.ConnKey = nodeKey(s.ConnRaw)
	}
	for _, raw := range s.ChainRaws {
		s.ChainKeys = append(s.ChainKeys, nodeKey(raw))
	}
	// Filled here rather than at connect time so it stays true after the live
	// toggle in settings flips it either way (ReapplySystemProxy).
	s.SystemProxy = s.Status == ConnConnected && s.Mode == ModeProxy && SystemProxyActive()
	// Derived for the same reason: a marker on disk, read cheaply, rather than
	// a flag that could be left behind by the run that set it.
	s.Blocked = killswitch.Standing()
	// The facts of the session that is up.
	if cm.startedWith != nil {
		s.AllRouted = cm.startedWith.AllTunnelled
		s.RoutingMode = cm.startedWith.RoutingMode
		s.Outdated = s.Status == ConnConnected && (cm.startedWith.outdated ||
			!cm.startedWith.Shared && cm.startedWith.DPISig != dpi.RoutedSig())
		s.Gaps = gapsToShow(cm.startedWith.gaps, s.Mode == ModeTUN && s.Blocked)
	}
	return s
}

// bytes is this session's counters, or zeros while nothing is counting. Read by
// the supervisor, which uses traffic that has already crossed the tunnel as the
// answer to "is it still alive" — see livenessWatch. Down is what came from the
// server (ServerDown), not what the local engine answered on its behalf.
func (cm *connManager) bytes() (up, down int64) {
	cm.mu.Lock()
	c := cm.counter
	cm.mu.Unlock()
	if c == nil {
		return 0, 0
	}
	return c.Up.Load(), c.ServerDown.Load()
}

// asked are the links of the servers that were asked for, in their order.
func (cs ConnState) asked() []string {
	if len(cs.ChainRaws) > 0 {
		return cs.ChainRaws
	}
	return []string{cs.ConnRaw}
}

// raws are those of all its servers, the permanent exit included.
func (cs ConnState) raws() []string {
	if cs.ExitRaw == "" {
		return cs.asked()
	}
	return append(slices.Clone(cs.asked()), cs.ExitRaw)
}

// ─────────────────────────── tabs ───────────────────────────────

type TabFile struct {
	Name string `json:"name"`
	// Path is the on-disk location of the file. We store only the path —
	// the content is read fresh on every fetch, so there's no in-memory
	// duplication and the file size becomes a non-issue. The trade-off:
	// if the file is moved or deleted between sessions, its entries are
	// dropped from the tab until the file returns (same behaviour URLs
	// already have when fetch fails).
	Path  string `json:"path"`
	Size  int64  `json:"size,omitempty"`  // last-known size in bytes, informational
	Mtime int64  `json:"mtime,omitempty"` // last-known mtime (unix seconds), informational
	// Disabled skips this file on fetch while keeping it in the tab's list (the
	// same on/off behaviour URL sources have via SourceDisabled).
	Disabled bool `json:"disabled,omitempty"`
	// Error is why the file did not load on the last fetch ("" when it did):
	// a missing file used to show as "Source unavailable" with no name.
	Error string `json:"error,omitempty"`
}

type Tab struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	IsMain     bool     `json:"is_main"`
	Closable   bool     `json:"closable"`
	SourceURL  string   `json:"source_url,omitempty"`
	SourceURLs []string `json:"source_urls,omitempty"`
	// SourceDisabled lists URL sources the user switched OFF in tab settings.
	// They stay in SourceURLs (so the row and its subscription info persist) but
	// are skipped on fetch. Matched by exact URL string.
	SourceDisabled []string  `json:"source_disabled,omitempty"`
	SourceFiles    []TabFile `json:"source_files,omitempty"`
	RefreshMin     int       `json:"refresh_min,omitempty"`
	ExcludeFilter  []string  `json:"exclude_filter,omitempty"`
	// ExcludeDisabled / RefreshDisabled turn OFF the exclude filter / auto-refresh
	// for this tab WITHOUT clearing their values (the filter rules and refresh
	// interval persist but aren't applied while off). Inverted bool so the JSON
	// zero value (omitted) means "enabled": both default ON for every tab.
	ExcludeDisabled bool `json:"exclude_disabled,omitempty"`
	RefreshDisabled bool `json:"refresh_disabled,omitempty"`
	// DedupMode is "" (off), "hide" (client-side view filter, reversible),
	// or "delete" (server-side removal, not reversible). The Tab.Dedup
	// boolean from earlier dev builds is auto-migrated to "hide" on load.
	DedupMode string `json:"dedup_mode,omitempty"`
	// AutoRefreshTest runs a background test of the tab's configs after a
	// SCHEDULED auto-refresh (never on a manual RELOAD): "" (off), "ping"
	// (ping only), or "speed" (full ping→speed). Independent of AUTO mode.
	AutoRefreshTest string `json:"auto_refresh_test,omitempty"`
	// Subs holds subscription metadata (title, traffic quota, expiry, …) parsed on
	// the last fetch from the response headers / "#"-comments — one entry per
	// source URL that carried any. Empty when none. Persisted so it shows
	// immediately on startup before the next re-fetch.
	Subs []subscription.Meta `json:"subs,omitempty"`
	// GitHub private-repo import (per-tab). When GitHubEnabled and owner/repo/
	// file/PAT are all set, the tab additionally pulls a config file from a
	// private GitHub repository via the Contents API on every fetch/refresh,
	// appended after URL + file sources. The PAT is stored in plaintext in
	// tabs.json (same trust level as the configs themselves).
	GitHubEnabled bool   `json:"github_enabled,omitempty"`
	GitHubOwner   string `json:"github_owner,omitempty"`
	GitHubRepo    string `json:"github_repo,omitempty"`
	GitHubFile    string `json:"github_file,omitempty"`
	// The token never leaves the program: not in the tab list every window and
	// web page receives, not in the settings dialog — it says only that one is
	// stored (github_pat_set, see MarshalJSON). The web interface runs over
	// plain HTTP, and it carried the token on every change of any tab.
	GitHubPAT string `json:"-"`
	// GitHubError is why the import failed on the last fetch ("" when it did not).
	GitHubError string `json:"github_error,omitempty"`
	// SourceLoaded says the tab's rows came from its sources: set by a fetch
	// that loaded, cleared when the rows are cleared. Removing every source
	// clears only such a tab — a tab of its own configurations was emptied by
	// GitHub import switched on and off, or a link typed and erased.
	SourceLoaded bool `json:"-"`
}

// MarshalJSON is the tab as the interface sees it: the GitHub token replaced
// by whether one is stored.
func (t Tab) MarshalJSON() ([]byte, error) {
	type plain Tab
	return json.Marshal(struct {
		plain
		GitHubPATSet bool `json:"github_pat_set,omitempty"`
	}{plain(t), t.GitHubPAT != ""})
}

// gitHubReady reports whether a tab's GitHub import is enabled and fully
// configured (owner, repo, file path and PAT all present).
func (t *Tab) gitHubReady() bool {
	return t.GitHubEnabled && t.GitHubOwner != "" && t.GitHubRepo != "" &&
		t.GitHubFile != "" && t.GitHubPAT != ""
}

// strInSlice reports whether s is present in list (exact match).
func strInSlice(s string, list []string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ─────────────────────────── SSE / state ─────────────────────────

type SSEEvent struct {
	Type    string      `json:"type"`
	Payload interface{} `json:"payload"`
	Tab     string      `json:"tab,omitempty"`
	// Lossy marks an event as safe to drop if the receiver's channel is
	// full. Use this for high-frequency intermediate events (live-progress
	// callbacks, in-flight byte counters, bulk progress ticks) where the
	// *next* event supersedes this one anyway. Terminal events (entry's
	// final OK/Failed status, conn state transitions, bulk_*_done) leave
	// this false so broadcast() blocks long enough to deliver them even
	// under heavy event flow. Field is JSON-omitted — only the server
	// inspects it. See broadcast() for the drop/block policy.
	Lossy bool `json:"-"`
}

type AppState struct {
	mu sync.RWMutex
	// The configurations, by tab, ordered by their index: every read is served
	// from here. configs.db is the copy on disk, loaded at a start and written on
	// changes.
	//
	// A configuration's name, link and index are changed with mu held for writing
	// and its own mutex: a reader holds either.
	tabEntries map[string][]*ConfigEntry
	tabs       []Tab
	fetching   map[string]bool      // tab_id -> its rows are being loaded: the spinner
	fetches    map[string]*fetchRun // tab_id -> the fetch of its sources under way
	activeTab  string
	xrayBin    string
	singboxBin string
	conn       *connManager
}

var state = &AppState{
	conn:       newConnManager(),
	tabEntries: make(map[string][]*ConfigEntry),
	fetching:   make(map[string]bool),
	fetches:    make(map[string]*fetchRun),
	activeTab:  "main",
	tabs:       []Tab{{ID: "main", Name: "Sources", IsMain: true, Closable: false}},
}

// tabLocked is the tab with an ID, nil when there is none. Caller holds
// state.mu, for writing if it changes the tab.
func tabLocked(id string) *Tab {
	for i := range state.tabs {
		if state.tabs[i].ID == id {
			return &state.tabs[i]
		}
	}
	return nil
}

// ─────────────────────────── the data folder ────────────────────

// Path helpers (osutil.AppDir/osutil.DataDir/osutil.RuntimeDir/osutil.DataPath/osutil.RuntimePath/
// osutil.FileExists) now live in paths.go — pointed at the vair2 data dir for 2.0.

// migrateDataLayout moves files from the legacy flat %LOCALAPPDATA%\vair layout
// into data/ and runtime/ subfolders, once. Called at startup BEFORE anything
// opens them. Safe on upgrade: each move only happens if the source exists and
// the destination doesn't (rename = atomic on the same volume); a failure leaves
// the file in place and osutil.DataPath()'s fallback still finds it.
func migrateDataLayout() {
	root := osutil.AppDir()
	osutil.DataDir()    // ensure dirs exist
	osutil.RuntimeDir() //
	move := func(name, sub string) {
		old := filepath.Join(root, name)
		if !osutil.FileExists(old) {
			return
		}
		dst := filepath.Join(root, sub, name)
		if osutil.FileExists(dst) {
			return // already migrated; leave the stray legacy file alone
		}
		if err := os.Rename(old, dst); err != nil {
			fmt.Fprintf(os.Stderr, "⚠ migrate %s → %s: %v\n", name, sub, err)
		}
	}
	for _, n := range []string{"configs.db", "tabs.json", "settings.json"} {
		move(n, "data")
	}
	move("proxy.active", "runtime")
}

// nextTabNumberLocked is the first number no tab has. Caller holds state.mu.
func nextTabNumberLocked() int {
	used := make(map[int]bool)
	for _, t := range state.tabs {
		// Support both old "custom-N" and new "tab-N-timestamp" formats
		name := t.ID
		if strings.HasPrefix(name, "custom-") {
			name = strings.TrimPrefix(name, "custom-")
		} else if strings.HasPrefix(name, "tab-") {
			name = strings.TrimPrefix(name, "tab-")
			if idx := strings.Index(name, "-"); idx > 0 {
				name = name[:idx] // "2-1713456789" → "2"
			}
		} else {
			continue
		}
		if n, err := strconv.Atoi(name); err == nil {
			used[n] = true
		}
	}
	for i := 1; ; i++ {
		if !used[i] {
			return i
		}
	}
}

// broadcast delivers a domain event to the frontend. SSE (the 1.10 transport,
// with its per-client Lossy / 2-second reliable tiers) was replaced by Wails
// events in 2.0: the runtime handles fan-out, so this just emits. The frontend
// listens via Events.On(ev.Type, …) and reads e.data.payload.
func (s *AppState) broadcast(ev SSEEvent) {
	// A config's ping/speed result changed → bump the sort-order cache version so
	// a ping/speed-sorted view re-sorts on its next read (see memSig). Cheap
	// atomic; the re-sort itself only happens when the frontend re-fetches.
	if ev.Type == "entry_update" {
		bumpResultVer()
	}
	Events.Emit(ev.Type, ev)
}
