package core

import (
	"regexp"
	"strings"
	"testing"

	"vair/internal/dpi"
)

// withDPIRunning makes the bypass look up for a test — the engine "running" on
// the given sites, with nothing behind it — and restores the state after. Off
// when routed is nil.
func withDPIRunning(t *testing.T, routed []string) {
	t.Helper()
	t.Cleanup(dpi.Pretend(routed))
}

func TestDPIProxySites(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.ProxyKillSwitch = false
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
	withDPIRunning(t, []string{"youtube.com", "1.2.3.4", "sub.example.org"})

	if got := strings.Join(dpiProxySites(), " "); got != "youtube.com sub.example.org" {
		t.Errorf("sites around the proxy = %q, want the two names and not the address", got)
	}

	// With the proxy kill-switch on nothing is skipped: a connection the browser
	// makes itself would be blocked, so the names stay with the proxy, whose
	// engine sends them out directly.
	settingsMu.Lock()
	appSettings.ProxyKillSwitch = true
	settingsMu.Unlock()
	if got := dpiProxySites(); got != nil {
		t.Errorf("sites skipped with the proxy kill-switch on: %v", got)
	}
	settingsMu.Lock()
	appSettings.ProxyKillSwitch = false
	settingsMu.Unlock()

	withDPIRunning(t, nil)
	if got := dpiProxySites(); got != nil {
		t.Errorf("sites skipped while the bypass is off: %v", got)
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
	rules := singboxRoutingRules(true)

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

	dns := listOnlyDNS()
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

// What the bypass does not open goes through the VPN in every routing mode, the
// modes that send the rest directly included: that is what the backup route says
// it does. So do its name and the Discord app's voice. The same when the engine
// has stopped by itself.
func TestSitesTheBypassDoesNotOpenGoThroughTheVPN(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.IPv6Mode, appSettings.ProxyKillSwitch = "blocked", false
	appSettings.DNSLeakProtection = true
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	// first is where the first rule naming the site sends it.
	first := func(rules []interface{}, site, names, to string) string {
		for _, r := range rules {
			m, _ := r.(map[string]interface{})
			ds, _ := m[names].([]string)
			for _, d := range ds {
				if d = strings.TrimPrefix(d, "domain:"); d == site || strings.HasSuffix(site, "."+d) {
					where, _ := m[to].(string)
					return where
				}
			}
		}
		return "no rule"
	}
	fallen := []string{"discord.media", "music.youtube.com", "example.org"}
	for _, c := range []struct {
		name   string
		bypass []string
	}{
		{"sets of a running bypass", []string{"youtube.com", "shop.example.org"}},
		{"a bypass that stopped", nil},
	} {
		undo := dpi.PretendFallen(c.bypass, fallen)
		for _, mode := range []string{"proxy_all", "only_blocked", "only_selected", "bypass_countries"} {
			settingsMu.Lock()
			appSettings.RoutingMode, appSettings.DirectDomains = mode, nil
			settingsMu.Unlock()
			sing, xray := singboxRoutingRules(true), xrayRoutingForProxy()["rules"].([]interface{})
			dns := buildSingboxTUNConfig(configNode("singbox"), "tun-test")["dns"].(map[string]interface{})["rules"].([]interface{})
			for _, site := range fallen {
				if got := first(sing, site, "domain_suffix", "outbound"); got != "proxy" {
					t.Errorf("%s, %s: the tunnel sends %s to %q", c.name, mode, site, got)
				}
				if got := first(xray, site, "domain", "outboundTag"); got != "proxy" {
					t.Errorf("%s, %s: the proxy sends %s to %q", c.name, mode, site, got)
				}
				if got := first(dns, site, "domain_suffix", "server"); got == "dns-dpi" || got == "dns-direct" || got == "no rule" {
					t.Errorf("%s, %s: the name %s is asked of %s", c.name, mode, site, got)
				}
			}
			for _, site := range c.bypass {
				if got := first(sing, site, "domain_suffix", "outbound"); got != "direct" {
					t.Errorf("%s, %s: the tunnel sends %s, which the bypass opens, to %q", c.name, mode, site, got)
				}
				if got := first(dns, site, "domain_suffix", "server"); got != "dns-dpi" {
					t.Errorf("%s, %s: the name %s is asked of %s", c.name, mode, site, got)
				}
			}
			voice := ""
			for _, r := range sing {
				if m, _ := r.(map[string]interface{}); m["process_path_regex"] != nil && m["network"] == "udp" {
					voice, _ = m["outbound"].(string)
				}
			}
			if voice != "proxy" {
				t.Errorf("%s, %s: Discord's voice goes to %q", c.name, mode, voice)
			}
		}
		// The skip list covers subdomains, so the parent of a fallen one is not on it.
		if got := strings.Join(dpiProxySites(), " "); c.bypass != nil && got != "shop.example.org" {
			t.Errorf("%s: the browser goes around the proxy for %q", c.name, got)
		}
		undo()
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

// No test is made while the strategies for the VPN servers are being checked: it
// would measure whatever strategy is being tried.
func TestNoTestsDuringACheckOfTheVPNStrategies(t *testing.T) {
	t.Cleanup(dpi.PretendVPNCheck())
	for name, start := range map[string]func() error{
		"PING ALL":  func() error { return PingAll("", "", nil) },
		"SPEED ALL": func() error { return SpeedAll("", "", nil) },
		"IP ALL":    func() error { return ExitAll("", "", nil) },
		"ping":      func() error { return PingOne(0, "x") },
	} {
		if start() == nil {
			t.Errorf("%s started during the check", name)
		}
	}
}
