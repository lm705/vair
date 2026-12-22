package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestOnlySelectedRouting checks the whitelist mode wiring for both engines:
// the user's proxy domains steer to "proxy", the built-in RU rule-sets are
// absent, and the default is direct.
func TestOnlySelectedRouting(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.RoutingMode = "only_selected"
	appSettings.ProxyDomains = []string{"youtube.com"}
	appSettings.ProxyDomainsDisabled = false
	appSettings.DirectDomains = nil
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() }()

	if routingMode() != "only_selected" {
		t.Fatalf("routingMode = %q, want only_selected", routingMode())
	}

	// ── xray ──
	xr := xrayRoutingForProxy()
	blob := flatten(xr)
	if !strings.Contains(blob, "youtube.com") {
		t.Fatalf("xray rules missing the selected domain: %s", blob)
	}
	if strings.Contains(blob, "ru-blocked") || strings.Contains(blob, "geosite:category-ru") {
		t.Fatalf("xray only_selected must not reference RU rule-sets: %s", blob)
	}
	// The selected domain must go to proxy; the catch-all network rule to direct.
	rules, _ := xr["rules"].([]interface{})
	var sawSelectedProxy, sawDefaultDirect bool
	for _, r := range rules {
		m := r.(map[string]interface{})
		if ds, ok := m["domain"].([]string); ok {
			for _, d := range ds {
				if strings.Contains(d, "youtube.com") && m["outboundTag"] == "proxy" {
					sawSelectedProxy = true
				}
			}
		}
		if m["network"] == "tcp,udp" && m["outboundTag"] == "direct" {
			sawDefaultDirect = true
		}
	}
	if !sawSelectedProxy {
		t.Fatal("xray: selected domain not routed to proxy")
	}
	if !sawDefaultDirect {
		t.Fatal("xray: default (catch-all) not routed direct")
	}

	// ── sing-box ──
	sbRules := singboxRoutingRules(true)
	sbBlob := flatten(map[string]interface{}{"rules": sbRules})
	if !strings.Contains(sbBlob, "youtube.com") {
		t.Fatalf("sing-box rules missing the selected domain: %s", sbBlob)
	}
	if strings.Contains(sbBlob, "geosite-ru") || strings.Contains(sbBlob, "geoip-ru") {
		t.Fatalf("sing-box only_selected must not reference RU rule-sets: %s", sbBlob)
	}
	route := map[string]interface{}{}
	applySingboxRouteMode(route)
	if route["final"] != "direct" {
		t.Fatalf("sing-box only_selected final = %v, want direct", route["final"])
	}
	if _, has := route["rule_set"]; has {
		t.Fatal("sing-box only_selected must not attach a rule_set")
	}
}

// TestBypassCountriesRouting covers the "everything except selected countries"
// mode: per-country rules in both engines, KZ as IP-only, the legacy bypass_ru
// mapping, and the missing-file guard on the sing-box side.
func TestBypassCountriesRouting(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	savedBin := binDir
	appSettings.RoutingMode = "bypass_countries"
	appSettings.BypassCountries = []string{"kz", "cn", "ru", "ir"} // any order in
	appSettings.DirectDomains = nil
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
		binDir = savedBin
	}()

	if routingMode() != "bypass_countries" {
		t.Fatalf("routingMode = %q", routingMode())
	}
	if got := bypassCountries(); len(got) != 4 || got[0] != "ru" || got[3] != "kz" {
		t.Fatalf("bypassCountries canonical order broken: %v", got)
	}

	// ── xray: TLD + geosite domains for ru/cn/ir, TLD-only for kz, ips for all ──
	xr := xrayRoutingForProxy()
	blob := flatten(xr)
	for _, want := range []string{"geosite:category-ru", "geosite:cn", "geosite:category-ir",
		"domain:ru", "domain:cn", "domain:ir", "domain:kz",
		"geoip:ru", "geoip:cn", "geoip:ir", "geoip:kz"} {
		if !strings.Contains(blob, want) {
			t.Fatalf("xray rules missing %q: %s", want, blob)
		}
	}
	if strings.Contains(blob, "geosite:category-kz") {
		t.Fatal("KZ has no geosite category (TLD+IP only)")
	}

	// ── legacy: stored bypass_ru behaves as bypass_countries with Russia ──
	settingsMu.Lock()
	appSettings.RoutingMode = "bypass_ru"
	settingsMu.Unlock()
	if routingMode() != "bypass_countries" {
		t.Fatalf("legacy bypass_ru: routingMode = %q", routingMode())
	}
	if got := bypassCountries(); len(got) != 1 || got[0] != "ru" {
		t.Fatalf("legacy bypass_ru: countries = %v, want [ru]", got)
	}

	// ── sing-box: rule_set defs + rules only for countries whose files exist ──
	settingsMu.Lock()
	appSettings.RoutingMode = "bypass_countries"
	appSettings.BypassCountries = []string{"ru", "kz"}
	settingsMu.Unlock()
	dir := t.TempDir()
	binDir = dir
	// Only the RU pair exists on disk; KZ's file is missing. Seed the refresh
	// throttle so the test doesn't hit the real upstream and download it (the
	// best-effort fetch would otherwise "fix" the missing file — correct in
	// production, but this test needs the missing-file guard exercised).
	ruRefreshMu.Lock()
	ruLastTry["geoip-kz.srs"] = time.Now()
	ruRefreshMu.Unlock()
	defer func() {
		ruRefreshMu.Lock()
		delete(ruLastTry, "geoip-kz.srs")
		ruRefreshMu.Unlock()
	}()
	for _, f := range []string{"geosite-ru.srs", "geoip-ru.srs"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	sets := singboxCountryRuleSets(bypassCountries())
	if len(sets) != 2 {
		t.Fatalf("expected 2 rule-set defs (ru only), got %d: %v", len(sets), sets)
	}
	sbBlob := flatten(map[string]interface{}{"rules": singboxRoutingRules(true)})
	if !strings.Contains(sbBlob, "geosite-ru") || !strings.Contains(sbBlob, "geoip-ru") {
		t.Fatalf("sing-box rules missing the RU sets: %s", sbBlob)
	}
	if strings.Contains(sbBlob, "geoip-kz") {
		t.Fatalf("sing-box must skip a country whose srs file is missing: %s", sbBlob)
	}
	route := map[string]interface{}{}
	applySingboxRouteMode(route)
	if route["final"] != "proxy" {
		t.Fatalf("bypass_countries final = %v, want proxy", route["final"])
	}
}

// TestOnlyBlockedCnRouting covers the "only blocked in China" mode: the GFW
// text list feeds proxy rules in both engines, the default is direct, and the
// main geosite references are absent (the mode uses no geo files at all).
func TestOnlyBlockedCnRouting(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	savedBin := binDir
	appSettings.RoutingMode = "only_blocked_cn"
	appSettings.ProxyDomains = nil
	appSettings.DirectDomains = nil
	appSettings.BlocklistURL = ""
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
		binDir = savedBin
	}()

	dir := t.TempDir()
	binDir = dir
	// A tiny stand-in GFW list; freshly written → the refresh skips the network.
	if err := os.WriteFile(filepath.Join(dir, "gfw.txt"),
		[]byte("# comment\nyoutube.com\n*.wikipedia.org\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if routingMode() != "only_blocked_cn" {
		t.Fatalf("routingMode = %q", routingMode())
	}

	xr := xrayRoutingForProxy()
	blob := flatten(xr)
	if !strings.Contains(blob, "domain:youtube.com") || !strings.Contains(blob, "domain:wikipedia.org") {
		t.Fatalf("xray rules missing GFW domains: %s", blob)
	}
	rules, _ := xr["rules"].([]interface{})
	last := rules[len(rules)-1].(map[string]interface{})
	if last["network"] != "tcp,udp" || last["outboundTag"] != "direct" {
		t.Fatalf("xray default must be direct: %v", last)
	}

	sbBlob := flatten(map[string]interface{}{"rules": singboxRoutingRules(true)})
	if !strings.Contains(sbBlob, "youtube.com") || !strings.Contains(sbBlob, "wikipedia.org") {
		t.Fatalf("sing-box rules missing GFW domains: %s", sbBlob)
	}
	route := map[string]interface{}{}
	applySingboxRouteMode(route)
	if route["final"] != "direct" {
		t.Fatalf("only_blocked_cn final = %v, want direct", route["final"])
	}
	if _, has := route["rule_set"]; has {
		t.Fatal("only_blocked_cn must not attach rule-sets")
	}
}

func flatten(v interface{}) string {
	var b strings.Builder
	var walk func(x interface{})
	walk = func(x interface{}) {
		switch t := x.(type) {
		case map[string]interface{}:
			for k, val := range t {
				b.WriteString(k)
				b.WriteByte('=')
				walk(val)
			}
		case []interface{}:
			for _, e := range t {
				walk(e)
			}
		case []string:
			for _, s := range t {
				b.WriteString(s)
				b.WriteByte(' ')
			}
		default:
			b.WriteString(fmt.Sprint(t))
			b.WriteByte(' ')
		}
	}
	walk(v)
	return b.String()
}
