package core

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
)

// trimBOM drops a leading UTF-8 byte-order mark.
//
// Every JSON file this program reads back can have been through an editor, and
// several Windows tools write that mark by default — Notepad once did,
// PowerShell 5.1's Set-Content -Encoding utf8 still does. encoding/json rejects
// it as a syntax error at byte zero, so the file "cannot be read" while looking
// perfectly correct on screen, and the whole configuration falls back to
// defaults. Three bytes off the front is the entire fix; the mark carries no
// information for a file whose encoding is already fixed at UTF-8.
func trimBOM(b []byte) []byte { return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}) }

// UnlockServiceDef is one saved service-check entry. It is the settings shape of
// core.unlockService, kept separate so the on-disk format does not move every
// time the checker grows a field.
type UnlockServiceDef struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	URL       string   `json:"url"`
	OpenIf    []string `json:"open_if,omitempty"`
	BlockedIf []string `json:"blocked_if,omitempty"`
}

type AppSettings struct {
	SourcesEnabled bool     `json:"sources_enabled"`
	RuSitesDirect  bool     `json:"ru_sites_direct"`
	DirectDomains  []string `json:"direct_domains"`
	DirectApps     []string `json:"direct_apps"`
	// DirectDomainsDisabled / DirectAppsDisabled turn OFF the split-tunnel routing
	// for the saved "Custom domains without VPN" / "Apps without VPN" lists
	// WITHOUT clearing them — the lists persist but aren't applied to the
	// generated routing. Inverted bool so the JSON zero value (omitted) means
	// "enabled": both features default ON.
	DirectDomainsDisabled bool `json:"direct_domains_disabled,omitempty"`
	DirectAppsDisabled    bool `json:"direct_apps_disabled,omitempty"`
	// BlockDomains is the "Block" rule list (dropped outbound — ads/telemetry/
	// unwanted hosts). Same entry syntax as the direct/proxy lists (domain, IP/
	// CIDR, full:/regexp:/domain:/geosite:/geoip: prefixes). Applied at the
	// highest user priority (block → direct → proxy → mode rules).
	BlockDomains         []string `json:"block_domains,omitempty"`
	BlockDomainsDisabled bool     `json:"block_domains_disabled,omitempty"`
	// RoutingMode selects the traffic policy:
	//   "bypass_countries" — everything through the VPN except the sites of the
	//                    countries in BypassCountries (their geosite/geoip go
	//                    direct). "bypass_ru" is the pre-2.1 name for the same
	//                    mode fixed to Russia (legacy RuSitesDirect=true).
	//   "only_blocked" — direct by default, only resources BLOCKED in Russia go
	//                    through the VPN (runetfreedom ru-blocked rule-sets).
	//   "only_blocked_cn" — direct by default, only resources BLOCKED in China go
	//                    through the VPN (the community GFW list, Loyalsoldier).
	//   "only_selected" — direct by default, only the user's own lists through.
	//   "proxy_all"    — everything through the VPN (legacy RuSitesDirect=false).
	// Unset is derived from the legacy RuSitesDirect toggle (see routingMode()),
	// so old settings files keep their behaviour without an explicit migration.
	RoutingMode string `json:"routing_mode,omitempty"`
	// BypassCountries is the country set for "bypass_countries": ISO codes from
	// bypassCountryOrder ("ru","cn","ir","kz") whose sites go DIRECT.
	BypassCountries []string `json:"bypass_countries,omitempty"`
	// ProxyDomains is the manual "Custom domains THROUGH VPN" list (mirror of
	// DirectDomains); meaningful in only_blocked mode. ProxyDomainsDisabled keeps
	// the list but stops applying it.
	ProxyDomains         []string `json:"proxy_domains,omitempty"`
	ProxyDomainsDisabled bool     `json:"proxy_domains_disabled,omitempty"`
	// BlocklistURL is the pre-2.1 SINGLE "through VPN (URL)" list. Kept for
	// migration only: the UI moves it into BlocklistURLs on first edit, and
	// blocklistURLs() falls back to it while it's still set.
	BlocklistURL string `json:"blocklist_url,omitempty"`
	// BlocklistURLs are the "through VPN (URL)" sources: one or more links to
	// plain-text domain lists, each fetched + auto-updated and routed through the
	// VPN. BlocklistURLsDisabled keeps the list but stops applying it.
	BlocklistURLs         []string `json:"blocklist_urls,omitempty"`
	BlocklistURLsDisabled bool     `json:"blocklist_urls_disabled,omitempty"`
	TrayEnabled           bool     `json:"tray_enabled"`
	// Per-user concurrency overrides for bulk tests. Zero / unset falls back
	// to the defaults below. Capped at sane upper bounds inside the
	// accessors so a fat-fingered "9999" doesn't melt the local network.
	PingConcurrency  int `json:"ping_concurrency,omitempty"`
	SpeedConcurrency int `json:"speed_concurrency,omitempty"`
	// ExitConcurrency is how many exit IP checks IP ALL runs at once.
	ExitConcurrency int `json:"exit_concurrency,omitempty"`
	// Customisable test endpoints. Empty → use built-in defaults
	// (pingTestURLDefault / speedTestURLDefault). The dropdown in
	// Settings → Testing lets the user pick a preset or "Custom URL".
	PingTestURL  string `json:"ping_test_url,omitempty"`
	SpeedTestURL string `json:"speed_test_url,omitempty"`
	// TunnelCheckURL is the address the live connection is checked with
	// (Settings → Connection): right after connecting, by AUTO and the
	// connection watch, and for the connection bar's ping. Empty → the
	// built-in one (autoProbeURL). Not a test address: those measure
	// configurations through test engines, this one the running tunnel.
	TunnelCheckURL string `json:"tunnel_check_url,omitempty"`
	// Fallback speed URL — used ONLY when the primary speed URL answers with
	// one of the SpeedFallbackOn statuses (429 by default). "" / unset → the
	// CacheFly default (on by default);
	// "__none" → fallback explicitly disabled; anything else → that URL. See
	// currentSpeedFallbackURL. Each attempt has its own bounded
	// http.Client.Timeout, so an unreachable fallback cannot extend the test
	// indefinitely or leak goroutines.
	SpeedTestURLFallback string `json:"speed_test_url_fallback,omitempty"`
	// SpeedFallbackOn is which HTTP statuses from the primary speed URL send the
	// test to the fallback: codes, ranges and classes, comma-separated —
	// "429, 403, 500-599" or "429, 5xx". "" means 429, the rate limit the
	// fallback was made for. Only answers from the test file's server count: a
	// connection that fails says something about the configuration, and a
	// second URL would not change it. See speedFallbackOn.
	SpeedFallbackOn string `json:"speed_fallback_on,omitempty"`
	// CheckIPURL is what the "check IP" button asks. Empty → the built-in
	// default. Any service that answers JSON will do: the reply is read by field
	// name, not by a shape (see CheckExit).
	CheckIPURL string `json:"check_ip_url,omitempty"`
	// Raw URL of the most recently connected config. Drives the "last"
	// badge in the table. Persisted so the badge survives restarts; only
	// one config carries it at a time.
	LastConnectedRaw string `json:"last_connected_raw,omitempty"`
	// LastConnectedChain is every hop of the last session when it was a chain,
	// entry first; empty for a single configuration. LastConnectedRaw holds
	// only the exit (the badge), and restoring from it alone brought the exit
	// back connected directly — the one thing a chain is there to avoid.
	LastConnectedChain []string `json:"last_connected_chain,omitempty"`
	// PermanentExit is the link of the server that every connection ends with, after
	// the one that was picked; "" for none (connect_exit.go).
	PermanentExit string `json:"permanent_exit,omitempty"`
	// Favorite configs, keyed by their raw URL (stable across reload/sort).
	// Starred rows sort to the top in the default order.
	Favorites []string `json:"favorites,omitempty"`
	// UpdateDismissedVersion is the newest version the user chose "don't show
	// again" for on the startup update banner. The banner stays hidden until a
	// version strictly newer than this is published (see checkForUpdate.Notify).
	UpdateDismissedVersion string `json:"update_dismissed_version,omitempty"`
	// VerboseLogs raises the xray/sing-box log level from warning→info so the
	// Logs panel shows the detailed per-connection lines. Takes effect on the
	// next connection.
	VerboseLogs bool `json:"verbose_logs,omitempty"`
	// KillSwitchPersistent extends the kill-switch past the tunnel's own life.
	// The engine's strict_route stops when the engine does; this holds the block
	// at the firewall, so a crash, a kill or Vair closing does not quietly return
	// the machine to its unprotected connection. Off by default, and deliberately
	// separate from KillSwitch: it is the one setting here that can leave a
	// machine with no way out.
	KillSwitchPersistent bool `json:"kill_switch_persistent,omitempty"`
	// ProxyKillSwitch blocks everything that does not go through the proxy.
	//
	// Proxy mode has never had a leak story: only applications that honour the
	// system proxy come through us, and everything else has always gone straight
	// out. This is the same firewall block the TUN kill-switch uses, with the
	// tunnel's interface replaced by "the engine and loopback" — so what is left
	// is the proxy, and nothing else. Off by default, and it needs the same
	// privileges TUN does, which proxy mode otherwise never asks for.
	ProxyKillSwitch bool `json:"proxy_kill_switch,omitempty"`
	// WatchConnection turns on the health check for a connection AUTO is not
	// managing: the same probe, interval and failure threshold AUTO uses, ending
	// in "the server stopped responding" and a notification instead of a switch.
	// Off by default — it drops a connection on the strength of a probe, and that
	// is a decision to opt into rather than to inherit. Irrelevant while AUTO is
	// on: AUTO watches the live node itself and moves to another one.
	WatchConnection bool `json:"watch_connection,omitempty"`
	// KeepConnections leaves the connections that are open on the server they
	// began on when the user picks another (handOver). Off by default: someone
	// who leaves a server by hand may want nothing to go through it any more.
	KeepConnections bool `json:"keep_connections,omitempty"`
	// AutoKeepConnections is the same for AUTO and a server that still works: one
	// that is too slow, or whose tab is not chosen any more. Off by default: a
	// download, or a site the browser has open, would stay on the slow server for
	// as long as it lasts.
	AutoKeepConnections bool `json:"auto_keep_connections,omitempty"`
	// ConnTracking lets the connections panel collect: a row per connection,
	// the bytes read to learn where it is going, the engine's log parsed for it.
	// Off by default — what it collects is a list of the sites visited, with the
	// program and the traffic, kept for the whole run and readable through the
	// web interface — so it starts only when the switch in the panel ("record")
	// is turned on. Replaces conn_tracking_off, which had it on by default.
	ConnTracking bool `json:"conn_tracking,omitempty"`
	// RuleStats, when on, counts how often each line of the user's rule lists
	// actually fires, so the settings screen can say "never matched" about a rule
	// that has a typo in it. It costs a debug-level sing-box log — that is where
	// the engine names the rule it matched — so it is off unless asked for.
	RuleStats bool `json:"rule_stats,omitempty"`
	// UnlockServices is the service-check list once the user has edited it:
	// added their own, renamed one, pointed one somewhere else. Empty means
	// nothing has been touched and the built-in list is used as it shipped —
	// which is also what "restore the defaults" does, by emptying this.
	UnlockServices []UnlockServiceDef `json:"unlock_services,omitempty"`
	// LogTests, when on, emits a [test] line per ping/speed result into the
	// Logs panel. Off by default — bulk tests are noisy.
	LogTests bool `json:"log_tests,omitempty"`
	// Per-round ping timeout (ms) and speed-test duration (seconds).
	// Zero / unset → built-in defaults (pingTimeout / speedDuration consts).
	// Clamped to sane bounds inside the accessors. Note that the speed test
	// always runs a ping first to warm the tunnel and get a fresh delay —
	// PingTimeoutMs applies to both standalone ping tests and that
	// pre-speed warm-up.
	PingTimeoutMs    int `json:"ping_timeout_ms,omitempty"`
	SpeedDurationSec int `json:"speed_duration_sec,omitempty"`
	// WarmupTimeoutMs bounds the un-measured warm-up request that primes the
	// tunnel (TCP + TLS/Reality handshake) before the timed ping rounds run.
	// A server that's slow to *establish* but fast once up (distant endpoint,
	// CDN, Reality) can exceed a tight warm-up and get falsely marked "timeout"
	// even though it works — so this is generous by default (4 s). Zero / unset
	// / out-of-range → the built-in warmupTimeout default. Clamped in
	// currentWarmupTimeout.
	WarmupTimeoutMs int `json:"warmup_timeout_ms,omitempty"`
	// Local proxy listen ports that other apps / the system proxy connect to
	// (they bind 127.0.0.1). Zero / unset / out-of-range → the built-in defaults
	// (connHTTPPort / connSOCKSPort). De-conflicted in currentProxyPorts; a change
	// takes effect on the next connection.
	HttpPort  int `json:"http_port,omitempty"`
	SocksPort int `json:"socks_port,omitempty"`
	// ProxyBind is the address the local HTTP/SOCKS proxy listeners bind to:
	//   "" / "127.0.0.1" → this machine only (default)
	//   "0.0.0.0"        → all interfaces (reachable from other devices on the LAN)
	//   any other IP     → a specific interface the user typed (custom)
	// Only expose beyond localhost on a trusted network: SOCKS keeps its random
	// per-launch credentials, HTTP has none. Applies on the next connection.
	// Supersedes the legacy ProxyAllowLAN bool (migrated on read in proxyBindHost).
	ProxyBind string `json:"proxy_bind,omitempty"`
	// Deprecated: use ProxyBind. Kept so an old settings.json still migrates.
	ProxyAllowLAN bool `json:"proxy_allow_lan,omitempty"`
	// NoSystemProxy: when on, connecting in proxy mode does NOT touch the
	// Windows system proxy — the local HTTP/SOCKS listeners still run, and only
	// apps explicitly pointed at them go through the tunnel ("non-system proxy"
	// mode). Off by default (the system proxy is set, as always).
	NoSystemProxy bool `json:"no_system_proxy,omitempty"`
	// ProxyGuardDisabled turns off the check that the OS proxy still points at
	// us while connected. Stored as the negative so the guard is on by default:
	// a hijacked setting sends traffic outside the tunnel while the app still
	// says "connected", which is the failure the user is least able to notice.
	// Worth turning off when another program is meant to own the setting.
	ProxyGuardDisabled bool `json:"proxy_guard_disabled,omitempty"`

	// Two text sizes and the language. ModalFontSize drives --modal-fs-base and
	// covers the dialogs — settings, tab settings, AUTO, connections, the
	// service check; default 12. AppFontSize drives --app-fs-base and covers the
	// main window — toolbar, tabs, table, connection bar, logs; default 13, the
	// size the window has always been.
	//
	// Two settings rather than one because the two have different room to grow:
	// a dialog is laid out by its content, while the table's columns have fixed
	// widths and the toolbar has one row to fit in.
	ModalFontSize int    `json:"modal_font_size,omitempty"`
	AppFontSize   int    `json:"app_font_size,omitempty"`
	Language      string `json:"language,omitempty"`
	// HideHints removes the explanatory paragraph under each setting in the
	// Settings, Tab-settings and auto-connect dialogs; an i mark beside each
	// name opens it instead. On by default since 2.7.0 (the user's call: the
	// dialogs are long, and a description is one click away). Not omitempty:
	// with the default on, an explicit "show them" is a false that has to be
	// written down, or the next start would read the default back.
	HideHints bool `json:"hide_hints"`
	// TableColumns is each tab's set of columns in the main table, by tab id:
	// which the user hid and in what order they stand (sanitizeTableColumns).
	// The widths are not here: they depend on the screen, and the window keeps
	// them itself.
	TableColumns map[string]TableColumns `json:"table_columns,omitempty"`
	// SettingsRev is the revision of the settings file, set by migrateSettings.
	// Zero in a file written before revisions existed. Program-owned: no
	// dialog writes it.
	SettingsRev int `json:"settings_rev,omitempty"`
	// Theme is the UI colour scheme: "" / "dark" (default) or "light". Applied
	// client-side by toggling body.theme-light; the server only stores it.
	Theme string `json:"theme,omitempty"`
	// Appearance is what the user chose over each base theme, "dark" and
	// "light": a ready theme and own colours by role (theme.go).
	Appearance map[string]Appearance `json:"appearance,omitempty"`
	// HideLogo takes the logo off the title bar, leaving the name.
	HideLogo bool `json:"hide_logo,omitempty"`
	// The background picture (background.go): BgImage marks which picture is
	// in the data folder, "" for none — the program's own, set when the
	// picture is. BgDim is how much of the window's colour lies over it (0–90
	// %), BgPanels how solid the main window's panels are over it (30–100 %;
	// 0 until the first picture; the window makes them more solid when the
	// text would not read), BgBlur how blurred it is under the panels (0–40
	// px; the picture itself stays sharp), and
	// BgControls how solid the buttons and the table's marks are over it
	// (0–100 %, 0 as without a picture).
	BgImage    string `json:"bg_image,omitempty"`
	BgDim      int    `json:"bg_dim,omitempty"`
	BgPanels   int    `json:"bg_panels,omitempty"`
	BgBlur     int    `json:"bg_blur,omitempty"`
	BgControls int    `json:"bg_controls,omitempty"`
	// TUN adapter MTU. Zero / unset / out-of-range → 9000 (current default).
	// Recommended values: 9000 (default, jumbo) or 1500 / 1408 if a slow
	// network can't handle big frames.
	TUNMTU int `json:"tun_mtu,omitempty"`
	// TUNStack is which TCP/IP stack sing-box runs inside the tunnel:
	// "" / "gvisor" (default), "mixed" or "system".
	//
	// It is the difference between "TUN costs a little CPU" and "TUN costs a
	// core". gVisor implements TCP in user space, in Go: every packet crossing
	// the tunnel is parsed, reassembled and re-emitted by the engine, which is
	// work proxy mode never does at all — there the application speaks SOCKS to
	// the engine and the operating system does the networking. "system" hands
	// TCP back to the OS and costs a fraction of it; "mixed" is system TCP with
	// gVisor's UDP. gVisor stays the default because it is the one that behaves
	// identically everywhere; the other two are worth trying on a machine where
	// the tunnel is expensive.
	TUNStack string `json:"tun_stack,omitempty"`
	// TunShareProxy also exposes Vair's HTTP/SOCKS proxy on the Proxy-access
	// address while a TUN connection is up, so another LAN device (a phone) can
	// route through this PC's tunnel. Off by default. Bind address + ports come
	// from ProxyBind / HttpPort / SocksPort; takes effect on the next connection.
	TunShareProxy bool `json:"tun_share_proxy,omitempty"`
	// ── Remote control over LAN (2.0.0) ─────────────────────────────
	// RemoteEnabled turns on an HTTP+SSE server on the LAN (port webPort) that
	// serves the same UI to a phone/browser in the same network. Off by default;
	// gated by RemoteToken. RemoteToken is a random secret generated on the first
	// enable — every request must present it (?key= or the auth header), so the
	// server ignores anyone on the network without the link/QR.
	RemoteEnabled bool   `json:"remote_enabled,omitempty"`
	RemoteToken   string `json:"remote_token,omitempty"`
	// RemotePort overrides the server port (0/unset → webPort, 19876). Lets 2.0
	// coexist with a running 1.10 release that already owns 19876.
	RemotePort int `json:"remote_port,omitempty"`
	// RemoteIP picks which of the machine's addresses the Settings UI puts in
	// the phone URL/QR (display only — the server listens on ALL interfaces).
	// Empty → the auto-ranked first LAN address.
	RemoteIP string `json:"remote_ip,omitempty"`

	// Traffic statistics. Inverted bool so the JSON zero value (omitted /
	// false) means "enabled" — matches the default-on UI.
	StatsDisabled bool `json:"stats_disabled,omitempty"`
	// Lifetime traffic counters, persisted between sessions. Bytes.
	StatsTotalUp   int64 `json:"stats_total_up,omitempty"`
	StatsTotalDown int64 `json:"stats_total_down,omitempty"`

	// ── DNS leak protection (1.5.0) ──────────────────────────────────
	// All zero-valued → 1.4.0 behaviour. Opt-in for now; once we have
	// field reports we'll consider flipping defaults in 1.6.0.
	//
	// DNSLeakProtection is the master switch. When ON the names of the sites
	// behind the tunnel are resolved through it, and strict_route's WFP filter
	// (Windows) stops every other program asking a resolver outside it — the
	// lookups Windows otherwise sends to the physical adapter's resolver in
	// parallel. When OFF those names go to the system resolver.
	// On by default (see appSettings initialiser). No omitempty: an explicit
	// "off" must round-trip to disk, otherwise it would silently revert to the
	// default on next launch.
	DNSLeakProtection bool `json:"dns_leak_protection"`
	// KillSwitch (TUN, only meaningful with DNSLeakProtection on): Vair's own
	// block of everything that tries to leave OUTSIDE the tunnel, so nothing
	// falls back to the physical NIC (tunnelblock_windows.go; the helper's
	// nftables table on Linux). DNS is DNSLeakProtection's, not this. ON by
	// default. No omitempty — an explicit "off" must round-trip to disk.
	KillSwitch bool `json:"kill_switch"`
	// BlockLAN is inverted: zero/false = LAN traffic allowed direct.
	// When true the ip_is_private→direct rule is removed and even
	// 192.168.x.x goes through the tunnel.
	BlockLAN bool `json:"block_lan,omitempty"`
	// SocksAuth protects the local SOCKS5 proxy (proxy mode) with a
	// username/password so other local apps can't use it or probe the VPN server.
	// OFF by default. When ON, the proxy SOCKS listener requires SocksUser/SocksPass
	// (generated at random if unset; editable / resettable from Settings). The
	// internal TUN handoff keeps its own separate auth regardless of this setting.
	SocksAuth bool   `json:"socks_auth,omitempty"`
	SocksUser string `json:"socks_user,omitempty"`
	SocksPass string `json:"socks_pass,omitempty"`
	// HttpAuth is the HTTP-proxy counterpart of SocksAuth: when ON, the local
	// HTTP proxy requires HttpUser/HttpPass (Basic auth). It applies to BOTH the
	// proxy-mode HTTP listener AND the TUN "share proxy over LAN" HTTP inbound.
	// OFF by default (the HTTP proxy stays open, as before).
	HttpAuth bool   `json:"http_auth,omitempty"`
	HttpUser string `json:"http_user,omitempty"`
	HttpPass string `json:"http_pass,omitempty"`
	// FakeIPDisabled is also inverted: zero/false = FakeIP enabled
	// (when DNSLeakProtection is on). FakeIP returns 198.18.0.0/15
	// pseudo-addresses for A/AAAA queries; real resolution happens
	// once a connection is made through the proxy outbound. Turning
	// it off falls back to real DNS via the proxy detour — slower
	// but more compatible with picky apps (P2P, WebRTC, custom
	// resolvers).
	// FakeIP is OFF by default → FakeIPDisabled defaults to true (see
	// appSettings initialiser). No omitempty for the same round-trip reason as
	// DNSLeakProtection.
	FakeIPDisabled bool `json:"fakeip_disabled"`
	// IPv6Mode decides what happens to IPv6 while a connection is up. Three
	// answers, because there are only three: keep it off the machine, carry it
	// through the tunnel, or let it go around. Empty = ipv6Blocked, which is
	// where users effectively already were — the DNS block asked for A records
	// only, so v6 rarely happened; what it could not stop was an application
	// with its own resolver, a literal address, or DNS leak protection turned
	// off, and those are the leaks this closes.
	IPv6Mode string `json:"ipv6_mode,omitempty"`
	// DNS server overrides. Empty falls back to the built-in default
	// for the slot (see dnsServerOr* helpers).
	BootstrapDNS string `json:"bootstrap_dns,omitempty"`
	// BootstrapDoHSeen is a bootstrap server of the user's own that has answered
	// DNS over HTTPS: it is not asked in plain DNS again (bootstrapdoh.go).
	BootstrapDoHSeen string `json:"bootstrap_doh_seen,omitempty"`
	// BootstrapStrict forbids the fallback to the system resolver when the
	// bootstrap server does not answer: the connection fails instead, and the
	// VPN server's name never reaches the provider's resolver.
	BootstrapStrict bool   `json:"bootstrap_strict,omitempty"` // plain UDP, IP-only
	DirectDNS       string `json:"direct_dns,omitempty"`       // for bypass traffic
	RemoteDNS       string `json:"remote_dns,omitempty"`       // through proxy
	// StaticHosts is a Windows-hosts-file-style domain→IP map.
	// Resolved before any DNS server is asked. Useful for hard-coded
	// VPN-server resolution, custom CNAME-like redirects, or
	// emergency bypass when DNS infrastructure is unreliable.
	StaticHosts map[string]string `json:"static_hosts,omitempty"`

	// ── Auto-connect / auto-switch (failover) (1.5.0) ────────────────
	// AutoConnect is the master switch for the whole feature. When OFF
	// the supervisor does nothing (zero overhead — no health probes). When
	// ON it implies connect-on-startup AND failover-while-connected — both
	// the separate toggles below were removed in favour of this single switch.
	AutoConnect bool `json:"auto_connect,omitempty"`
	// AutoConnectOnStart is DEPRECATED (the toggle was removed). AutoConnect now
	// always connects on startup. Retained only so old settings files round-trip
	// without error; no longer read.
	AutoConnectOnStart bool `json:"auto_connect_on_start,omitempty"`
	// AutoSwitch is DEPRECATED (the toggle was removed). Failover is now intrinsic
	// to AutoConnect (always on when the feature is on). Retained only so old
	// settings files round-trip without error; no longer read.
	AutoSwitch bool `json:"auto_switch,omitempty"`
	// AutoTabs is the candidate pool: the set of tab IDs whose configs
	// auto-connect / failover may choose from. Empty ⇒ defaults to the
	// main "Sources" tab (["main"]).
	AutoTabs []string `json:"auto_tabs,omitempty"`
	// AutoMode selects the connection mode for auto actions:
	// "" (remember last) / "proxy" / "tun". "tun" downgrades to "proxy"
	// when not running as admin.
	AutoMode string `json:"auto_mode,omitempty"`
	// AutoHealthSec is the live-tunnel probe interval in seconds
	// (default 15, clamped ≥5 at use-site).
	AutoHealthSec int `json:"auto_health_sec,omitempty"`
	// AutoFailThreshold is the number of consecutive failed probes before
	// a failover switch is triggered (default 2).
	AutoFailThreshold int `json:"auto_fail_threshold,omitempty"`

	// ReconnectOnStart brings back the connection that was up when the program
	// last closed. Off by default: starting a program is not the same as asking
	// it to send your traffic somewhere. It is also what makes the persistent
	// kill switch hold across a close — see core/restore.go.
	ReconnectOnStart bool `json:"reconnect_on_start,omitempty"`
	// LastSessionActive is whether a connection was up the last time anything
	// was recorded. Set on connect, cleared by an explicit disconnect, and
	// deliberately left alone by shutdown — which is what tells a start that
	// there is something to come back to.
	LastSessionActive bool `json:"last_session_active,omitempty"`
	// AutoPingRefresh re-pings the candidate pool after a config-list refresh
	// (auto-refresh / manual / startup) so failover can rank the fresh list by
	// real delay. Default ON; turn off to avoid the extra test traffic. No
	// omitempty: a default-true bool must persist an explicit false.
	AutoPingRefresh bool `json:"auto_ping_refresh"`
	// The switch tolerance: how much better a candidate has to be before AUTO
	// leaves a working connection, and how long it must stay before it may leave
	// at all. Without them AUTO flaps between servers that differ by noise.
	// Absent means the built-in default (20 ms / 15 % / 60 s); zero is a value.
	// They were plain numbers with omitempty, so a 0 typed into the panel was
	// never written, and "no wait" quietly became sixty seconds.
	AutoSwitchToleranceMs *int `json:"auto_switch_tolerance_ms,omitempty"`
	AutoSwitchSpeedPct    *int `json:"auto_switch_speed_pct,omitempty"`
	AutoMinDwellSec       *int `json:"auto_min_dwell_sec,omitempty"`
	// AutoMaxLatencyMs is the live-probe round-trip budget in milliseconds.
	// When AutoSwitch is on and the live link stays reachable but slower than
	// this for AutoFailThreshold checks in a row, the app fails over to the
	// fastest candidate. Default 300. 0 = disabled (only a dead link triggers
	// failover). No omitempty: a non-zero default must let an explicit 0 (the
	// user disabling the speed check) survive a restart.
	AutoMaxLatencyMs int `json:"auto_max_latency_ms"`
	// AutoRankBySpeed orders ping-OK candidates by descending measured download
	// speed (SpeedMBps) instead of ascending ping delay. Configs without a
	// speed result fall back to delay order. Default off.
	AutoRankBySpeed bool `json:"auto_rank_by_speed,omitempty"`
	// AutoRankStable ranks candidates on their measured history — typical delay
	// plus a charge for jitter and for failed probes — instead of on the last
	// measurement alone. Off by default: it changes which server AUTO picks, and
	// a change of that kind should be asked for rather than arrive with an
	// update. Needs a few measurements per server before it does anything.
	AutoRankStable bool `json:"auto_rank_stable,omitempty"`
	// AutoRankMode is what AUTO ranks candidates by, and it replaces the two
	// booleans above — which were never independent: speed decided and history
	// only broke ties, so two switches offered four states that meant three
	// things, one of them silently unreachable.
	//
	//	"delay"         the last measured ping (the original behaviour)
	//	"speed"         the last measured download speed
	//	"history"       typical delay, charged for jitter and for failed probes
	//	"speed_history" the speed a server can be relied on: typical less spread
	//
	// Empty means "derive it from the old pair", which autoRankMode does. The old
	// fields are still written, so a downgrade keeps the setting.
	AutoRankMode string `json:"auto_rank_mode,omitempty"`
	// AutoPreferLast makes AUTO try the last connected config first when it
	// connects from nothing — at start, when switched on, after a disconnect —
	// as long as that config is a candidate and passed its latest ping. Off by
	// default since 2.7.0: the first connection goes to the top of the ranking,
	// the row the panel's candidate list shows first. It used to be the only
	// behaviour, and a server the ranking had long since left behind kept being
	// chosen just for having been used. Failover always follows the ranking.
	AutoPreferLast bool `json:"auto_prefer_last,omitempty"`
	// LastConnectedMode records the mode ("proxy"/"tun") of the most
	// recent connection, so AutoMode="" (remember last) can reuse it.
	LastConnectedMode string `json:"last_connected_mode,omitempty"`
	// SelectedMode is the proxy/tun pill on the main window — the mode the user
	// is looking at, whether or not they have connected in it yet.
	//
	// It exists because "remember last" used to mean LastConnectedMode alone,
	// and the two can disagree for as long as someone flips the pill without
	// connecting: the window said proxy, the AUTO panel said proxy, and AUTO
	// brought servers up in TUN because that was the mode of a session from an
	// hour ago. The pill is what the user believes is selected, so that is what
	// "remember last" now reads first.
	SelectedMode string `json:"selected_mode,omitempty"`

	// TLSFingerprint is the uTLS ClientHello fingerprint xray mimics for TLS /
	// Reality nodes (chrome, firefox, safari, ios, edge, random, randomized).
	// A config's own fp= always wins; this is the fallback when it has none.
	// Without it xray uses Go's TLS stack, which DPI can fingerprint — so the
	// default is "chrome", the one most traffic looks like. "" → chrome.
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`

	// MuxEnabled packs the programs' connections into a few connections to the
	// server (xray's Mux.Cool) for the configurations that can take it — see
	// enginecfg mux.go. MuxConcurrency is how many share one; 0 → 8.
	MuxEnabled     bool `json:"mux_enabled,omitempty"`
	MuxConcurrency int  `json:"mux_concurrency,omitempty"`

	// RuleOrder is the order the custom rule lists are checked in: "block",
	// "direct", "proxy" in any order (enginecfg rule_order.go). Empty → that order.
	RuleOrder []string `json:"rule_order,omitempty"`

	// RulesJSONEnabled puts the JSON rules (RulesJSON: an array of xray-style
	// routing rules) in place of the three custom lists — enginecfg rules_json.go.
	RulesJSONEnabled bool   `json:"rules_json_enabled,omitempty"`
	RulesJSON        string `json:"rules_json,omitempty"`

	// ── DPI bypass: the zapret engine (3.0.0) ───────────────────────────
	// Whether it is on is not here: that is the engine running (internal/dpi), and
	// the engine ends with the program.
	//
	// DPIStartWithApp turns the bypass on at every launch, without a server.
	// OFF by default.
	DPIStartWithApp bool `json:"dpi_start_with_app,omitempty"`
	// DPIPreset is the id of the chosen preset in the staged bundle; empty lets
	// the helper refuse until one is picked, and the UI defaults it to the
	// bundle's first.
	DPIPreset string `json:"dpi_preset,omitempty"`
	// DPIServices are the ids of bundle-defined domain sets the user turned on
	// (youtube, discord…); DPIDomains are the user's own host names. Both are
	// validated by the helper before the engine sees them.
	//
	// DPIServices has NO omitempty on purpose: nil (never written) means the user
	// has not chosen, and the app then uses the bundle's default services; an
	// explicit empty list means the user turned everything off and is left empty.
	// omitempty would erase that difference on disk and re-select the defaults
	// after a deliberate clear.
	DPIServices []string `json:"dpi_services"`
	DPIDomains  []string `json:"dpi_domains,omitempty"`
	// DPISubnets are the ids of bundle-defined IP sets the user turned on, for
	// the presets' profiles that select by address (their "#@ipset" sections).
	// OFF (none) by default: such a set reaches whole networks, not sites.
	DPISubnets []string `json:"dpi_subnets,omitempty"`
	// DPIGameFilter adds the preset's UDP game section (voice and games), when
	// the preset has one. ON by default: nil (never set) is on, so only a
	// choice the user made turns it off. A pointer so that choice survives
	// omitempty — a plain false used to be the default and was dropped.
	DPIGameFilter *bool `json:"dpi_game_filter,omitempty"`
	// DPIFallback checks, while a VPN is connected, whether the sites' bypass
	// still opens the chosen sets, and sends a set it no longer opens through
	// the VPN until it opens again (fallback.go there). OFF by default.
	DPIFallback bool `json:"dpi_fallback,omitempty"`
	// DPIDNS is how the bypass sites' names are resolved while they go around
	// the tunnel (or the proxy, with the proxy kill-switch): "" — DoH to Quad9
	// (9.9.9.9), the default; "quad9", "cloudflare", "google", "adguard" — DoH
	// to that resolver by address; "direct" — Direct DNS, as every other name
	// that goes around the tunnel; or the user's own DoH address or https URL
	// (see BypassDoH). DoH, because a plain UDP answer for a site the
	// provider blocks is the easiest thing for the provider to forge.
	DPIDNS string `json:"dpi_dns,omitempty"`
	// DPIVPN turns on the bypass for the VPN servers' own handshake: the engine
	// acts on the TLS handshake the VPN engine sends to its server — for the
	// connection and for the PING and SPEED tests — with the strategy
	// DPIVPNStrategy names in the bundle's "vpn" list ("" = the first). OFF by
	// default. Runs in the same engine as the sites' bypass; see
	// vpn.go there.
	DPIVPN         bool   `json:"dpi_vpn,omitempty"`
	DPIVPNStrategy string `json:"dpi_vpn_strategy,omitempty"`
	// DPIVPNQUIC and DPIVPNWireGuard name the strategies for the VPN servers
	// over UDP (3.1.0): QUIC — Hysteria, Hysteria2, TUIC — and WireGuard, WARP
	// included; each from the bundle's "vpn" list of that kind. "" is no bypass
	// for that kind of server, the default; a name the bundle no longer has
	// means its first strategy of that kind. Under the same switch (DPIVPN).
	DPIVPNQUIC      string `json:"dpi_vpn_quic,omitempty"`
	DPIVPNWireGuard string `json:"dpi_vpn_wireguard,omitempty"`
	// DPISitesOff turns the sites' half of the bypass off, leaving the engine
	// to the VPN servers' (DPIVPN). The two are switched apart in the DPI panel;
	// the dpi control in the main window turns the bypass off and back on with
	// whichever of them were on (dpi.SetPart). False — the sites — by default,
	// which is what the bypass was before it had two halves.
	DPISitesOff bool `json:"dpi_sites_off,omitempty"`
	// DPIPickSets and DPIPickSites are what the preset picker checks: the sets
	// whose check addresses it opens and the sites it opens by name. Apart from
	// what the bypass works on, so a check can include a site the bypass is not
	// used for yet. NO omitempty, as for DPIServices: nil means "as the bypass"
	// (its chosen sets, its own sites), an empty list means none.
	DPIPickSets  []string `json:"dpi_pick_sets"`
	DPIPickSites []string `json:"dpi_pick_sites"`

	// AutostartEnabled launches Vair at Windows logon (HKCU Run key, started
	// minimized via the --autostart flag). Off by default. Reconciled with the
	// registry whenever settings are saved (see applyAutostart).
	AutostartEnabled bool `json:"autostart_enabled,omitempty"`

	// DeepLinkEnabled registers the vair:// URL scheme so clicking a
	// vair://import/<sub|config> link opens Vair and imports it. ON by default;
	// no omitempty so an explicit "off" round-trips to disk. Reconciled with the
	// registry on every settings save (see registerDeepLink).
	DeepLinkEnabled bool `json:"deep_link_enabled"`

	// LogToFile mirrors the Logs panel to a rotating file in the runtime dir
	// (buffered, rotated at 5 MiB, one old file kept). OFF by default: the
	// engines' access lines record which hosts were visited, so this is an
	// opt-in debugging aid, not a default.
	LogToFile bool `json:"log_to_file,omitempty"`
}

// recordLastConnected remembers the raw of the most recently connected
// config so the UI can tag exactly one row with a "last" badge. Persisted
// (saveSettings) so the badge survives a restart; a no-op when the raw is
// already current to avoid needless disk writes on reconnect.
func recordLastConnected(raw string, chain []string, mode ConnMode) {
	if raw == "" {
		return
	}
	settingsMu.Lock()
	appSettings.LastConnectedRaw = raw
	appSettings.LastConnectedChain = nil
	if len(chain) > 1 {
		appSettings.LastConnectedChain = append([]string(nil), chain...)
	}
	if mode != "" {
		appSettings.LastConnectedMode = string(mode)
	}
	// Written on every successful connect, not only when the configuration
	// changed: a start after a crash reads this to know there was a session to
	// bring back.
	appSettings.LastSessionActive = true
	settingsMu.Unlock()
	saveSettings()
}

// broadcastSettings tells every window that the settings changed.
//
// There is more than one window: the detached AUTO panel is a second copy of
// the frontend, and it read the settings once, at startup. Switching the
// language (or the theme, or the hint density) in the main window left it as it
// was — most visibly the language, which simply stayed as it had been.
func broadcastSettings(s AppSettings) {
	state.broadcast(SSEEvent{Type: "settings_update", Payload: s})
}

// trimList is a list without its blank lines and the spaces around the rest.
func trimList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// Defaults: DNS leak protection ON, FakeIP OFF (FakeIPDisabled=true) — picked
// for safer out-of-the-box TUN behaviour (DNS through the tunnel, real DoH
// rather than FakeIP for app compatibility).
func defaultSettings() AppSettings {
	return AppSettings{SourcesEnabled: true, DNSLeakProtection: true, KillSwitch: true, FakeIPDisabled: true, AutoHealthSec: 15, AutoFailThreshold: 2, AutoSwitch: true, AutoPingRefresh: true, AutoMaxLatencyMs: 300, DeepLinkEnabled: true, HideHints: true}
}

var appSettings = defaultSettings()

var settingsMu sync.RWMutex

// settingsRev is the current revision of the settings file. A new default
// reaches only the files that do not mention the setting; a change that has to
// reach the files that do is made once by migrateSettings, for a file below
// the revision the change belongs to, and the file is stamped so it is never
// made again.
const settingsRev = 2

// migrateSettings brings settings written by an older version up to the
// current revision, and reports whether it changed anything.
//
// Revision 1 (2.7.0): setting descriptions hidden for everyone. Hidden is the
// default since 2.7.0, but a file that already said "shown" — every one written
// by a 2.7.0 test build, where the switch is stored either way — kept them
// shown. Once only: someone who turns them back on afterwards keeps them on.
//
// Revision 2 (3.0.0): the background picture became glass — sharp, and blurred
// only under the panels and the table. A picture whose look was still the old
// defaults (55 % dimming, 80 % panels, no blur) moves to the new ones; what
// the user set stays.
func migrateSettings(s *AppSettings) bool {
	// SPLIT was a mode of the 3.0.0 test builds only, and is gone: a full TUN
	// sends the bypass sites around the tunnel itself and keeps the kill-switch.
	// Whoever had it selected is on TUN.
	split := false
	for _, m := range []*string{&s.SelectedMode, &s.AutoMode, &s.LastConnectedMode} {
		if *m == "split" {
			*m, split = string(ModeTUN), true
		}
	}
	if s.SettingsRev >= settingsRev {
		return split
	}
	if s.SettingsRev < 1 {
		s.HideHints = true
	}
	if s.SettingsRev < 2 && s.BgPanels != 0 {
		if s.BgDim == 55 {
			s.BgDim = defaultBgDim
		}
		if s.BgPanels == 80 {
			s.BgPanels = defaultBgPanels
		}
		if s.BgBlur == 0 {
			s.BgBlur = defaultBgBlur
		}
	}
	s.SettingsRev = settingsRev
	return true
}

func loadSettings() {
	found := settingsFile.load(func(data []byte) error {
		s, err := decodeSettings(data)
		if err != nil {
			return err
		}
		settingsMu.Lock()
		appSettings = s
		settingsMu.Unlock()
		return nil
	})
	settingsMu.Lock()
	migrated := false
	if found == stateRead || found == stateFromBackup {
		migrated = migrateSettings(&appSettings)
	} else {
		// The defaults are the settings, and already the current revision:
		// there is nothing older to bring up to date.
		appSettings.SettingsRev = settingsRev
	}
	settingsMu.Unlock()
	if migrated || found == stateFromBackup {
		saveSettings()
	}
}

// decodeSettings reads a settings file over a COPY of the current settings and
// hands it back only when the whole file decoded. encoding/json fills fields
// as it goes, so decoding straight into appSettings left a file that failed
// halfway applied halfway: some of the user's values, some defaults.
func decodeSettings(data []byte) (AppSettings, error) {
	settingsMu.RLock()
	s := appSettings
	settingsMu.RUnlock()
	if err := json.Unmarshal(trimBOM(data), &s); err != nil {
		return AppSettings{}, err
	}
	return s, nil
}

func saveSettings() {
	settingsFile.save(func() ([]byte, error) {
		settingsMu.RLock()
		defer settingsMu.RUnlock()
		return json.MarshalIndent(appSettings, "", "  ")
	})
}
