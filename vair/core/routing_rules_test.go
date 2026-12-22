package core

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestClassifyRules(t *testing.T) {
	b := classifyRules([]string{
		"youtube.com",            // plain domain
		"1.2.3.4",                // IP
		"10.0.0.0/8",             // CIDR
		"full:exact.example.com", // exact
		"regexp:.*\\.ads\\.net",  // regex
		"domain:vk.com",          // explicit suffix
		"geosite:category-ads",   // xray-only category
		"geoip:cn",               // xray-only category
		"  ",                     // blank, dropped
	})

	wantXD := []string{"domain:youtube.com", "full:exact.example.com", "regexp:.*\\.ads\\.net", "domain:vk.com", "geosite:category-ads"}
	if !reflect.DeepEqual(b.xDomains, wantXD) {
		t.Fatalf("xDomains = %v, want %v", b.xDomains, wantXD)
	}
	wantXI := []string{"1.2.3.4", "10.0.0.0/8", "geoip:cn"}
	if !reflect.DeepEqual(b.xIPs, wantXI) {
		t.Fatalf("xIPs = %v, want %v", b.xIPs, wantXI)
	}
	// sing-box: categories dropped; the rest split by matcher type.
	if !reflect.DeepEqual(b.sSuffix, []string{"youtube.com", "vk.com"}) {
		t.Fatalf("sSuffix = %v", b.sSuffix)
	}
	if !reflect.DeepEqual(b.sExact, []string{"exact.example.com"}) {
		t.Fatalf("sExact = %v", b.sExact)
	}
	if !reflect.DeepEqual(b.sRegex, []string{".*\\.ads\\.net"}) {
		t.Fatalf("sRegex = %v", b.sRegex)
	}
	if !reflect.DeepEqual(b.sIPs, []string{"1.2.3.4", "10.0.0.0/8"}) {
		t.Fatalf("sIPs = %v", b.sIPs)
	}
}

func TestRuleEmission(t *testing.T) {
	b := classifyRules([]string{"a.com", "1.2.3.4"})

	// xray: one domain rule + one ip rule, tagged.
	xr := xrayRules(b, "proxy")
	if len(xr) != 2 {
		t.Fatalf("xray rules = %d, want 2", len(xr))
	}
	if xr[0].(map[string]interface{})["outboundTag"] != "proxy" ||
		xr[1].(map[string]interface{})["outboundTag"] != "proxy" {
		t.Fatalf("xray tag wrong: %v", xr)
	}

	// sing-box direct: suffix + ip_cidr rules with "outbound".
	sd := singboxListRules(b, "direct", false)
	if len(sd) != 2 {
		t.Fatalf("sing-box direct rules = %d, want 2", len(sd))
	}
	for _, r := range sd {
		m := r.(map[string]interface{})
		if m["outbound"] != "direct" {
			t.Fatalf("sing-box outbound wrong: %v", m)
		}
		if _, isBlock := m["action"]; isBlock {
			t.Fatalf("non-block rule must not set action: %v", m)
		}
	}

	// sing-box block: action reject, no outbound.
	sb := singboxListRules(b, "", true)
	for _, r := range sb {
		m := r.(map[string]interface{})
		if m["action"] != "reject" {
			t.Fatalf("block rule must reject: %v", m)
		}
		if _, hasOut := m["outbound"]; hasOut {
			t.Fatalf("block rule must not set outbound: %v", m)
		}
	}

	if classifyRules(nil).empty() != true {
		t.Fatal("empty entries must yield empty buckets")
	}
}

// TestUserRulesPriority checks the fixed block → direct → proxy order in both
// engines, and that user rules apply even in proxy_all mode.
func TestUserRulesPriority(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings = AppSettings{
		RoutingMode:   "proxy_all",
		BlockDomains:  []string{"ads.example"},
		DirectDomains: []string{"bank.example"},
		ProxyDomains:  []string{"blocked.example"},
	}
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() }()

	// ── xray: find the index of each user rule by its domain, assert ordering ──
	xr := xrayRoutingForProxy()
	rules := xr["rules"].([]interface{})
	idxOf := func(domain, tag string) int {
		for i, r := range rules {
			m := r.(map[string]interface{})
			if m["outboundTag"] != tag {
				continue
			}
			if ds, ok := m["domain"].([]string); ok {
				for _, d := range ds {
					if strings.Contains(d, domain) {
						return i
					}
				}
			}
		}
		return -1
	}
	block, direct, proxy := idxOf("ads.example", "block"), idxOf("bank.example", "direct"), idxOf("blocked.example", "proxy")
	if block < 0 || direct < 0 || proxy < 0 {
		t.Fatalf("missing a user rule: block=%d direct=%d proxy=%d", block, direct, proxy)
	}
	if !(block < direct && direct < proxy) {
		t.Fatalf("xray priority wrong: block=%d direct=%d proxy=%d", block, direct, proxy)
	}

	// ── sing-box: block(reject) before direct before proxy ──
	sb := singboxRoutingRules(true)
	sIdx := func(domain, kind string) int {
		for i, r := range sb {
			m := r.(map[string]interface{})
			ds, ok := m["domain_suffix"].([]string)
			if !ok || len(ds) == 0 || ds[0] != domain {
				continue
			}
			switch kind {
			case "block":
				if m["action"] == "reject" {
					return i
				}
			default:
				if m["outbound"] == kind {
					return i
				}
			}
		}
		return -1
	}
	sBlock, sDirect, sProxy := sIdx("ads.example", "block"), sIdx("bank.example", "direct"), sIdx("blocked.example", "proxy")
	if sBlock < 0 || sDirect < 0 || sProxy < 0 {
		t.Fatalf("sing-box missing a user rule: block=%d direct=%d proxy=%d", sBlock, sDirect, sProxy)
	}
	if !(sBlock < sDirect && sDirect < sProxy) {
		t.Fatalf("sing-box priority wrong: block=%d direct=%d proxy=%d", sBlock, sDirect, sProxy)
	}
}

// The apps list is matched against a process's full path, and the patterns it
// generates are the whole reason "Apps without VPN" works at all: sing-box
// compares process names byte for byte, and no Windows program is spelled the
// way the picker lists it. Each case here is a real path the engine reported.
func TestProcessMatchRegex(t *testing.T) {
	for _, tc := range []struct {
		entry   string
		match   []string
		nomatch []string
	}{
		{
			entry:   "discord.exe",
			match:   []string{`C:\Users\win\AppData\Local\Discord\Discord.exe`, `C:\x\discord.exe`},
			nomatch: []string{`C:\x\notdiscord.exe`, `C:\discord.exe.bak`, `C:\discord\other.exe`},
		},
		{
			// No extension: the field has always offered "firefox", and on Windows
			// the process is firefox.exe.
			entry:   "firefox",
			match:   []string{`C:\Program Files\Mozilla Firefox\firefox.exe`, "/usr/lib/firefox/firefox"},
			nomatch: []string{"/usr/bin/firefox-bin", `C:\x\firefoxx.exe`},
		},
		{
			// A full path is how two programs with one name are told apart.
			entry:   `C:\Program Files\Git\bin\git.exe`,
			match:   []string{`C:\Program Files\Git\bin\git.exe`, `c:\program files\git\bin\GIT.EXE`},
			nomatch: []string{`C:\Users\win\scoop\git.exe`},
		},
		{
			entry:   "/usr/bin/curl",
			match:   []string{"/usr/bin/curl"},
			nomatch: []string{"/opt/usr/bin/curl", "/usr/bin/curling"},
		},
		{
			// A partial path has to start where a path component starts.
			entry:   `bin\curl.exe`,
			match:   []string{`C:\msys64\bin\curl.exe`},
			nomatch: []string{`C:\msys64\sbin\curl.exe`},
		},
	} {
		pat := processMatchRegex(tc.entry)
		re, err := regexp.Compile(pat)
		if err != nil {
			t.Errorf("%q produced %q, which does not compile: %v", tc.entry, pat, err)
			continue
		}
		for _, p := range tc.match {
			if !re.MatchString(p) {
				t.Errorf("%q → %q did not match %q", tc.entry, pat, p)
			}
		}
		for _, p := range tc.nomatch {
			if re.MatchString(p) {
				t.Errorf("%q → %q wrongly matched %q", tc.entry, pat, p)
			}
		}
	}
	if got := processMatchRegex("   "); got != "" {
		t.Errorf("a blank line produced %q, want no rule at all", got)
	}
}

// The generated rule reaches the config under the key the engine understands,
// with one pattern per line of the list.
func TestDirectAppsReachTheRules(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.DirectApps = []string{"Discord.exe", "", "steam"}
	appSettings.DirectAppsDisabled = false
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() }()

	for _, r := range singboxRoutingRules(true) {
		m := r.(map[string]interface{})
		pats, ok := m["process_path_regex"].([]string)
		if !ok {
			continue
		}
		if m["outbound"] != "direct" {
			t.Errorf("apps rule routes to %v, want direct", m["outbound"])
		}
		if len(pats) != 2 {
			t.Fatalf("got %d patterns %q, want 2 — the blank line should be dropped", len(pats), pats)
		}
		return
	}
	t.Fatal("no process_path_regex rule in the generated routing")
}

// A test starts its own engine for the configuration it is measuring, and which
// binary that is depends on the protocol. Both have to leave the machine
// directly whatever the tunnel is running: a speed measured through the tunnel
// is a measurement of the tunnel.
//
// And they are named by the path they were started from. A name is four bytes
// anyone can call their program, and what it buys is a route around the tunnel.
func TestBothEnginesAreKeptOutOfTheTunnel(t *testing.T) {
	withEngineBins := func(xray, singbox string) {
		state.mu.Lock()
		prevX, prevS := state.xrayBin, state.singboxBin
		state.xrayBin, state.singboxBin = xray, singbox
		state.mu.Unlock()
		t.Cleanup(func() {
			state.mu.Lock()
			state.xrayBin, state.singboxBin = prevX, prevS
			state.mu.Unlock()
		})
	}
	carveOut := func() map[string]interface{} {
		for _, r := range singboxRoutingRules(true) {
			m := r.(map[string]interface{})
			if m["outbound"] != "direct" {
				continue
			}
			if _, ok := m["process_path_regex"]; ok {
				return m
			}
			if _, ok := m["process_name"]; ok {
				return m
			}
		}
		return nil
	}

	// The shipped shape: the engines we actually spawn, by path.
	withEngineBins(`C:\Users\u\AppData\Local\vair\bin\xray.exe`, `C:\Users\u\AppData\Local\vair\bin\sing-box.exe`)
	m := carveOut()
	if m == nil {
		t.Fatal("no engine carve-out at all — every test would be measured through the tunnel")
	}
	pats, _ := m["process_path_regex"].([]string)
	if len(pats) != 2 {
		t.Fatalf("carve-out = %v, want one pattern per engine", m)
	}
	for _, want := range []string{`xray\.exe$`, `sing-box\.exe$`} {
		found := false
		for _, p := range pats {
			found = found || strings.HasSuffix(p, want)
		}
		if !found {
			t.Errorf("patterns %v do not anchor %s", pats, want)
		}
	}
	for _, p := range pats {
		if !strings.HasPrefix(p, `(?i)^`) {
			t.Errorf("pattern %q is not anchored at the start — a path merely ending this way would leave the tunnel too", p)
		}
		if _, err := regexp.Compile(p); err != nil {
			t.Errorf("pattern %q does not compile: %v", p, err)
		}
	}

	// Before the paths are registered there is nothing to anchor, and the rule
	// falls back to the names rather than vanishing.
	withEngineBins("", "")
	m = carveOut()
	if m == nil {
		t.Fatal("no carve-out when the engine paths are unknown")
	}
	if names, _ := m["process_name"].([]string); len(names) != 4 {
		t.Errorf("fallback carve-out = %v, want the four engine names", m)
	}
}
