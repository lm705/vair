package core

import (
	"regexp"
	"strings"
	"testing"
)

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
