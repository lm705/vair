package core

import (
	"regexp"
	"strings"
	"testing"

	"vair/helper/api"
)

// withDPIRunning makes the bypass look up for a test — the engine "running" on
// the given sites, with nothing behind it — and restores the state after. Off
// when routed is nil.
func withDPIRunning(t *testing.T, routed []string) {
	t.Helper()
	dpi.Lock()
	old, oldNote := dpi.run, dpi.note
	if routed == nil {
		dpi.run = dpiRun{}
	} else {
		dpi.run = dpiRun{on: true, preset: "general", own: routed, routed: routed, sig: listSignature(routed)}
	}
	dpi.Unlock()
	t.Cleanup(func() {
		dpi.Lock()
		dpi.run, dpi.note = old, oldNote
		dpi.Unlock()
	})
}

// The sites go around the VPN while the engine is up, and only then. The stored
// switch used to decide, and it outlives the program: after a restart it still
// read "on" with no engine, and the sites were sent direct for nothing.
func TestDPIRoutedDomainsFollowTheEngine(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.DPIEnabled = true // what a previous run left in the file
	appSettings.DPIDomains = []string{"youtube.com"}
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	withDPIRunning(t, nil)
	if got := effectiveDPIDomains(); got != nil {
		t.Fatalf("sites routed with no engine running: %v", got)
	}
	if dpiRoutedSig() != "" {
		t.Error("a signature with nothing routed")
	}

	withDPIRunning(t, []string{"youtube.com", "discord.com"})
	got := effectiveDPIDomains()
	if len(got) != 2 || got[0] != "youtube.com" || got[1] != "discord.com" {
		t.Fatalf("routed sites = %v", got)
	}
	if dpiRoutedSig() == "" {
		t.Error("no signature while sites are routed")
	}
}

func TestDPIProxyBypass(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.ProxyKillSwitch = false
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
	withDPIRunning(t, []string{"youtube.com", "1.2.3.4", "sub.example.org"})

	win := dpiProxyBypass(true)
	wantWin := map[string]bool{"youtube.com": true, "*.youtube.com": true, "sub.example.org": true, "*.sub.example.org": true}
	for _, e := range win {
		if e == "1.2.3.4" || e == "*.1.2.3.4" {
			t.Errorf("an IP leaked into the proxy skip list: %q", e)
		}
		delete(wantWin, e)
	}
	if len(wantWin) != 0 {
		t.Errorf("Windows skip list missing %v (got %v)", wantWin, win)
	}

	unix := dpiProxyBypass(false)
	wantUnix := map[string]bool{"youtube.com": true, ".youtube.com": true, "sub.example.org": true, ".sub.example.org": true}
	for _, e := range unix {
		delete(wantUnix, e)
	}
	if len(wantUnix) != 0 {
		t.Errorf("GNOME skip list missing %v (got %v)", wantUnix, unix)
	}

	// With the proxy kill-switch on nothing is skipped: a connection the browser
	// makes itself would be blocked, so the names stay with the proxy, whose
	// engine sends them out directly.
	settingsMu.Lock()
	appSettings.ProxyKillSwitch = true
	settingsMu.Unlock()
	if got := dpiProxyBypass(true); got != nil {
		t.Errorf("skip entries with the proxy kill-switch on: %v", got)
	}
	settingsMu.Lock()
	appSettings.ProxyKillSwitch = false
	settingsMu.Unlock()

	// Off → nothing added beyond the built-in private ranges.
	withDPIRunning(t, nil)
	if got := dpiProxyBypass(true); got != nil {
		t.Errorf("skip entries returned while the bypass is off: %v", got)
	}
}

// The skip list of the system proxy is bounded: a set of sites runs to hundreds
// of names and WinINET stops reading long before that.
func TestDPIProxyBypassIsBounded(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.ProxyKillSwitch = false
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	var many []string
	for i := 0; i < 400; i++ {
		many = append(many, "site-number-"+strings.Repeat("x", i%7)+itoa(i)+".example.org")
	}
	withDPIRunning(t, many)
	got := dpiProxyBypass(true)
	if len(got) == 0 || len(got) >= 2*len(many) {
		t.Fatalf("want a bounded, non-empty list, got %d entries", len(got))
	}
	if n := len(strings.Join(got, ";")); n > dpiProxyBypassBudget+64 {
		t.Errorf("skip list is %d characters, over the budget of %d", n, dpiProxyBypassBudget)
	}
	if got[0] != many[0] {
		t.Errorf("the list does not start with the first site: %q", got[0])
	}
}

func TestDPIBucketRoutesDirectAfterBlock(t *testing.T) {
	withDPIRunning(t, []string{"youtube.com"})
	// A full tunnel sends the bypass sites out directly too: the bypass acts on
	// the connection sing-box makes again from the physical adapter.
	direct := false
	for _, r := range singboxRoutingRules(true) {
		m, _ := r.(map[string]interface{})
		suf, _ := m["domain_suffix"].([]string)
		for _, s := range suf {
			if s == "youtube.com" && m["outbound"] == "direct" {
				direct = true
			}
		}
	}
	if !direct {
		t.Fatal("a full tunnel does not route the bypass site direct")
	}
	// A SPLIT tunnel and a proxy session do.
	found := false
	for _, r := range singboxRoutingRules(false) {
		m, _ := r.(map[string]interface{})
		suf, _ := m["domain_suffix"].([]string)
		for _, s := range suf {
			if s == "youtube.com" && m["outbound"] == "direct" {
				found = true
			}
		}
	}
	if !found {
		t.Error("a proxy session does not route the bypass site direct")
	}
	rules := singboxRoutingRulesFor(true, true)

	blockAt, dpiAt := -1, -1
	for i, r := range rules {
		m, ok := r.(map[string]interface{})
		if !ok {
			continue
		}
		suf, _ := m["domain_suffix"].([]string)
		if m["action"] == "reject" && blockAt < 0 {
			blockAt = i
		}
		for _, s := range suf {
			if s == "youtube.com" && m["outbound"] == "direct" {
				dpiAt = i
			}
		}
	}
	if dpiAt < 0 {
		t.Fatal("the DPI domain was not routed direct")
	}
	if blockAt >= 0 && dpiAt < blockAt {
		t.Error("the DPI bucket must come after the block rules")
	}
}

// In proxy mode the local engine is xray, and whatever reaches it for a bypass
// site goes out directly — the route the proxy kill-switch leaves open, and the
// one a name past the system skip list takes.
func TestDPISitesGoDirectInXrayRouting(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.RoutingMode = "proxy_all"
	appSettings.ProxyDomains = []string{"youtube.com"} // the user also sends it through the VPN
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
	withDPIRunning(t, []string{"youtube.com"})

	directAt, proxyAt := -1, -1
	for i, r := range xrayRoutingForProxy()["rules"].([]interface{}) {
		m := r.(map[string]interface{})
		ds, _ := m["domain"].([]string)
		for _, d := range ds {
			if d != "domain:youtube.com" {
				continue
			}
			if m["outboundTag"] == "direct" && directAt < 0 {
				directAt = i
			}
			if m["outboundTag"] == "proxy" && proxyAt < 0 {
				proxyAt = i
			}
		}
	}
	if directAt < 0 {
		t.Fatal("xray has no direct rule for the bypass site")
	}
	if proxyAt >= 0 && directAt > proxyAt {
		t.Error("the through-VPN rule comes before the bypass rule: the site would go into the VPN")
	}

	withDPIRunning(t, nil)
	for _, r := range xrayRoutingForProxy()["rules"].([]interface{}) {
		m := r.(map[string]interface{})
		ds, _ := m["domain"].([]string)
		for _, d := range ds {
			if d == "domain:youtube.com" && m["outboundTag"] == "direct" {
				t.Fatal("the bypass site is routed direct with the bypass off")
			}
		}
	}
}

// In a list-only mode a bypass site that is also on the tunnelled list — a
// blocked site the bypass was aimed at — resolves outside the tunnel (over the
// bypass sites' DoH, dns-dpi, or Direct DNS when that is chosen), ahead of the
// lists that would resolve it through the tunnel.
func TestDPISitesResolveDirectInListOnlyModes(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.RoutingMode = "only_selected"
	appSettings.ProxyDomains = []string{"discord.com", "example.org"}
	appSettings.IPv6Mode = "blocked"
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
	withDPIRunning(t, []string{"discord.com"})

	dns := buildDNSBlockDirectDefault(nil, nil)
	directAt, tunAt := -1, -1
	for i, r := range dns["rules"].([]interface{}) {
		m := r.(map[string]interface{})
		suf, _ := m["domain_suffix"].([]string)
		for _, s := range suf {
			if s != "discord.com" {
				continue
			}
			if (m["server"] == "dns-dpi" || m["server"] == "dns-direct") && directAt < 0 {
				directAt = i
			}
			if m["server"] == "dns-remote" && tunAt < 0 {
				tunAt = i
			}
		}
	}
	if directAt < 0 {
		t.Fatal("the bypass site has no rule resolving it outside the tunnel in a list-only mode")
	}
	if tunAt >= 0 && directAt > tunAt {
		t.Error("the through-VPN rule comes first: the site would be resolved through the tunnel")
	}
}

// What a start runs with: a preset the sets still have, the sets' defaults when
// nothing was ever chosen, the user's sites as bare names, and the game filter
// only on a preset that has a game section.
func TestPlanDPI(t *testing.T) {
	m := api.DPIManifest{
		Presets:  []api.DPIItem{{ID: "general"}, {ID: "voice", Game: true}},
		Services: []api.DPIItem{{ID: "discord", Default: true}, {ID: "youtube"}},
	}
	set := func(preset string, services, domains []string, game bool) {
		settingsMu.Lock()
		appSettings.DPIPreset, appSettings.DPIServices = preset, services
		appSettings.DPIDomains, appSettings.DPIGameFilter = domains, &game
		settingsMu.Unlock()
	}
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	// A fresh install: nothing chosen.
	set("", nil, nil, false)
	p := planDPI(m)
	if p.preset != "general" || len(p.services) != 1 || p.services[0] != "discord" || p.game {
		t.Errorf("fresh plan = %+v", p)
	}
	// A preset from older sets, a pasted address, a wildcard, an address and a
	// duplicate among the sites.
	set("test", []string{"youtube"}, []string{"https://Meduza.io/feature", "*.rutracker.org", "10.0.0.1", "meduza.io", " "}, true)
	p = planDPI(m)
	if p.preset != "general" {
		t.Errorf("stale preset planned as %q", p.preset)
	}
	if len(p.own) != 2 || p.own[0] != "meduza.io" || p.own[1] != "rutracker.org" {
		t.Errorf("own sites = %v, want [meduza.io rutracker.org]", p.own)
	}
	if p.game {
		t.Error("the game filter is planned on a preset with no game section")
	}
	// The game filter holds where the preset has the section.
	set("voice", []string{}, nil, true)
	p = planDPI(m)
	if !p.game || p.preset != "voice" {
		t.Errorf("voice plan = %+v", p)
	}
	if p.services == nil || len(p.services) != 0 {
		t.Errorf("a cleared selection was replaced: %v", p.services)
	}
}

// An engine that stopped by itself stops being routed for, and says why.
func TestDPIEngineLost(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.DPIEnabled = true
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
	withDPIRunning(t, []string{"discord.com"})

	dpiStateFromHelper(api.DPIState{Running: true}) // not a loss
	if effectiveDPIDomains() == nil {
		t.Fatal("a running state cleared the routes")
	}
	dpiStateFromHelper(api.DPIState{Running: false, Conflict: "GoodbyeDPI"})
	if effectiveDPIDomains() != nil {
		t.Error("sites are still routed around the VPN for an engine that is gone")
	}
	dpi.Lock()
	note := dpi.note
	dpi.Unlock()
	if !strings.Contains(note, "GoodbyeDPI") {
		t.Errorf("the reason does not name the conflicting tool: %q", note)
	}
	settingsMu.RLock()
	on := appSettings.DPIEnabled
	settingsMu.RUnlock()
	if on {
		t.Error("the stored switch still reads on")
	}
}

// The servers kept out of interception: recent ones last, bounded, addresses
// only — and noting one never starts anything while the bypass is off.
func TestNoteVPNServers(t *testing.T) {
	dpi.Lock()
	old := dpi.servers
	dpi.servers = nil
	dpi.Unlock()
	t.Cleanup(func() { dpi.Lock(); dpi.servers = old; dpi.Unlock() })
	withDPIRunning(t, nil)

	noteVPNServers("203.0.113.7", "not-an-address.example", "127.0.0.1", "")
	noteVPNServers("2001:db8::1")
	noteVPNServers("203.0.113.7") // seen again: moves to the end, no duplicate
	got := dpiExcludedServers()
	if len(got) != 2 || got[0] != "2001:db8::1" || got[1] != "203.0.113.7" {
		t.Fatalf("servers = %v", got)
	}
	for i := 0; i < dpiServersKept+5; i++ {
		noteVPNServers("198.51.100." + itoa(i+1))
	}
	got = dpiExcludedServers()
	if len(got) != dpiServersKept {
		t.Fatalf("kept %d servers, want %d", len(got), dpiServersKept)
	}
	if got[len(got)-1] != "198.51.100."+itoa(dpiServersKept+5) {
		t.Errorf("the latest server is not last: %v", got)
	}
	if dpiRestartQueued.Load() {
		t.Error("a restart was queued with the bypass off")
	}
}

// A session remembers what the bypass routed when its routes were written, and
// says so when that has changed since.
func TestSessionNoticesTheBypassChanging(t *testing.T) {
	withDPIRunning(t, []string{"discord.com"})
	f := captureSessionFacts("sing-box")
	if f.DPISites != 1 || f.DPISig == "" {
		t.Fatalf("facts = %d sites, sig %q", f.DPISites, f.DPISig)
	}
	cm := newConnManager()
	cm.startedWith = f
	cm.state = ConnState{Status: ConnConnected, Mode: ModeTUN}
	if cm.snap().DPIStale {
		t.Error("stale with nothing changed")
	}
	withDPIRunning(t, []string{"discord.com", "youtube.com"})
	if !cm.snap().DPIStale {
		t.Error("the bypass sites changed and the session does not say so")
	}
	withDPIRunning(t, nil)
	if !cm.snap().DPIStale {
		t.Error("the bypass was turned off and the session does not say so")
	}
	cm.state.Mode = ModeProxy
	if !cm.snap().DPIStale {
		t.Error("a proxy session does not notice the bypass changing")
	}
}

// With Discord's voice servers on the bypass list, a tunnel sends the Discord
// app's voice (UDP by address) around the VPN with them — and nothing else's.
func TestDiscordVoiceGoesWithTheBypassInATunnel(t *testing.T) {
	find := func(rules []interface{}) map[string]interface{} {
		for _, r := range rules {
			m, _ := r.(map[string]interface{})
			if pats, ok := m["process_path_regex"].([]string); ok && m["network"] == "udp" {
				for _, p := range pats {
					if strings.Contains(p, "Discord") {
						return m
					}
				}
			}
		}
		return nil
	}
	withDPIRunning(t, []string{"discord.com", "discord.media", "youtube.com"})
	r := find(singboxRoutingRules(true))
	if r == nil {
		t.Fatal("a tunnel with Discord on the bypass leaves its voice to the routing mode")
	}
	if r["outbound"] != "direct" {
		t.Errorf("voice rule goes to %v", r["outbound"])
	}
	if pr, _ := r["port_range"].([]string); len(pr) != 1 || pr[0] != "1024:65535" {
		t.Errorf("voice rule ports = %v, want 1024:65535 (QUIC on 443 stays out)", r["port_range"])
	}
	pats := r["process_path_regex"].([]string)
	for _, path := range []string{`C:\Users\a\AppData\Local\Discord\app-1.0.9200\Discord.exe`, `/usr/share/discord/Discord`, `C:\x\DiscordCanary.exe`} {
		hit := false
		for _, p := range pats {
			if regexp.MustCompile(p).MatchString(path) {
				hit = true
			}
		}
		if !hit {
			t.Errorf("%s is not matched by %v", path, pats)
		}
	}
	for _, path := range []string{`C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\x\NotDiscord.exe`} {
		for _, p := range pats {
			if regexp.MustCompile(p).MatchString(path) {
				t.Errorf("%s is matched by %s", path, p)
			}
		}
	}
	// A proxy session has no programs to tell apart: no rule.
	if find(singboxRoutingRules(false)) != nil {
		t.Error("a proxy session got the voice rule")
	}

	// Discord's sites but not its voice servers, or no Discord at all: no rule.
	withDPIRunning(t, []string{"discord.com", "youtube.com"})
	if find(singboxRoutingRules(true)) != nil {
		t.Error("voice taken out of the tunnel without discord.media on the list")
	}
	withDPIRunning(t, nil)
	if find(singboxRoutingRules(true)) != nil {
		t.Error("voice taken out of the tunnel with the bypass off")
	}
}
