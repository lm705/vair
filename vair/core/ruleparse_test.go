package core

import (
	"os"
	"strings"
	"testing"
)

// What people paste is read as what they meant, and what cannot be a rule is
// said to be one rather than going in and never matching — or, for a broken
// expression, stopping sing-box from starting at all.
func TestARuleIsReadAsMeant(t *testing.T) {
	for _, tc := range []struct{ in, want, err string }{
		{"example.com", "example.com", ""},
		{"*.Example.COM", "example.com", ""},
		{".example.com", "example.com", ""},
		{"https://www.example.org/path?q=1#x", "www.example.org", ""},
		{"example.com:8443", "example.com", ""},
		{"user@example.net", "example.net", ""},
		{"президент.рф", "xn--d1abbgf6aiiy.xn--p1ai", ""},
		{"full:*.a.example", "full:a.example", ""},
		{"domain:https://b.example/", "domain:b.example", ""},
		{"regexp:^api\\.Example\\.org$", "regexp:^api\\.Example\\.org$", ""}, // case kept: \D is not \d
		{"10.0.0.0/8", "10.0.0.0/8", ""},
		{"http://1.2.3.4/", "1.2.3.4", ""},
		{"2001:db8::1", "2001:db8::1", ""},
		{"geoip:CN", "geoip:cn", ""},
		{"regexp:(unclosed", "", "regexp"},
		{"regexp:", "", "regexp"},
		{"exa mple.com", "", "host"},
		{"example..com", "", "host"},
		{"https://", "", "host"},
	} {
		got := CheckRules([]string{tc.in})
		if len(got) != 1 {
			t.Fatalf("%q: %d answers", tc.in, len(got))
		}
		if got[0].Value != tc.want || got[0].Error != tc.err {
			t.Errorf("%q → value %q error %q, want %q %q", tc.in, got[0].Value, got[0].Error, tc.want, tc.err)
		}
	}
	if d := CheckRules([]string{"regexp:(unclosed"})[0].Detail; !strings.Contains(d, "missing closing )") {
		t.Errorf("the engine's own words are not passed on: %q", d)
	}
}

// RFC 3492's own examples, and the label the country zone is written in.
func TestPunycode(t *testing.T) {
	for in, want := range map[string]string{
		"рф":        "p1ai",
		"президент": "d1abbgf6aiiy",
		"bücher":    "bcher-kva",
		"пример":    "e1afmkfd",
	} {
		if got, err := punycode(in); err != nil || got != want {
			t.Errorf("punycode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// A broken expression is left out of both configurations instead of making
// sing-box refuse to start, and the lines around it still apply.
func TestABrokenRuleIsLeftOut(t *testing.T) {
	b := classifyRules([]string{"regexp:(unclosed", "*.ok.example", "regexp:^fine\\.example$"})
	if len(b.sRegex) != 1 || b.sRegex[0] != "^fine\\.example$" {
		t.Errorf("sing-box expressions = %v, want only the valid one", b.sRegex)
	}
	if len(b.sSuffix) != 1 || b.sSuffix[0] != "ok.example" {
		t.Errorf("sing-box suffixes = %v, want ok.example", b.sSuffix)
	}
	for _, x := range b.xDomains {
		if strings.Contains(x, "unclosed") {
			t.Errorf("xray got the broken expression: %v", b.xDomains)
		}
	}
}

// Block wins over every other rule, as the setting says: a program on the
// apps-without-VPN list and an address on the local network included. It used
// to come after both, and an app on the list reached a blocked site.
func TestBlockComesBeforeAppsAndTheLAN(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings = AppSettings{
		RoutingMode:  "proxy_all",
		BlockDomains: []string{"blocked.example", "192.168.1.50"},
		DirectApps:   []string{"curl"},
	}
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() }()

	first := map[string]int{}
	for i, r := range singboxRoutingRules(true) {
		m := r.(map[string]interface{})
		var kind string
		switch {
		case m["action"] == "reject" && m["domain_suffix"] != nil:
			kind = "block"
		case m["process_path_regex"] != nil:
			kind = "apps"
		case m["ip_is_private"] != nil:
			kind = "lan"
		default:
			continue
		}
		if _, seen := first[kind]; !seen {
			first[kind] = i
		}
	}
	if len(first) != 3 || !(first["block"] < first["apps"] && first["block"] < first["lan"]) {
		t.Errorf("sing-box order = %v, want block before apps and the LAN", first)
	}

	rules := xrayRoutingForProxy()["rules"].([]interface{})
	blockAt, lanAt := -1, -1
	for i, r := range rules {
		m := r.(map[string]interface{})
		if m["outboundTag"] == "block" && blockAt < 0 {
			blockAt = i
		}
		if ips, ok := m["ip"].([]string); ok && len(ips) > 0 && ips[0] == "geoip:private" {
			lanAt = i
		}
	}
	if blockAt < 0 || lanAt < 0 || blockAt > lanAt {
		t.Errorf("xray: block at %d, private addresses at %d — want block first", blockAt, lanAt)
	}
}

// The "through VPN (URL)" lists are shown in the country-bypass mode, so they
// apply there: a site on one goes through the tunnel even in a bypassed
// country's zone, and its name is resolved through the tunnel too. They used
// to be fetched and then ignored.
func TestURLListsApplyWhenCountriesAreBypassed(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	savedBin := binDir
	defer func() {
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
		binDir = savedBin
	}()
	binDir = t.TempDir()
	const url = "http://lists.example/through-vpn.txt"
	if err := os.WriteFile(customBlocklistPathFor(url), []byte("ya.ru\n"), 0644); err != nil {
		t.Fatal(err)
	}
	settingsMu.Lock()
	appSettings = AppSettings{RoutingMode: "bypass_countries", BypassCountries: []string{"ru"}, BlocklistURLs: []string{url}}
	settingsMu.Unlock()

	// xray: the list's rule, to the proxy, before the country's zone goes direct.
	listAt, zoneAt := -1, -1
	for i, r := range xrayRoutingForProxy()["rules"].([]interface{}) {
		m := r.(map[string]interface{})
		ds, _ := m["domain"].([]string)
		for _, d := range ds {
			if d == "domain:ya.ru" && m["outboundTag"] == "proxy" {
				listAt = i
			}
			if d == "domain:ru" && m["outboundTag"] == "direct" {
				zoneAt = i
			}
		}
	}
	if listAt < 0 || zoneAt < 0 || listAt > zoneAt {
		t.Errorf("xray: list rule at %d, country zone at %d — want the list first", listAt, zoneAt)
	}

	// sing-box: the same order.
	listAt, zoneAt = -1, -1
	for i, r := range singboxRoutingRules(true) {
		m := r.(map[string]interface{})
		ds, _ := m["domain_suffix"].([]string)
		for _, d := range ds {
			if d == "ya.ru" && m["outbound"] == "proxy" {
				listAt = i
			}
			if d == "ru" && m["outbound"] == "direct" {
				zoneAt = i
			}
		}
	}
	if listAt < 0 || zoneAt < 0 || listAt > zoneAt {
		t.Errorf("sing-box: list rule at %d, country zone at %d — want the list first", listAt, zoneAt)
	}

	// DNS: the list's names go to the tunnelled server, ahead of the zone's
	// direct one.
	var servers []interface{}
	listAt, zoneAt = -1, -1
	for i, r := range dnsDirectRules(&servers, "dns-remote") {
		m := r.(map[string]interface{})
		ds, _ := m["domain_suffix"].([]string)
		for _, d := range ds {
			if d == "ya.ru" && m["server"] == "dns-remote" {
				listAt = i
			}
			if d == "ru" && m["server"] == "dns-direct" {
				zoneAt = i
			}
		}
	}
	if listAt < 0 || zoneAt < 0 || listAt > zoneAt {
		t.Errorf("DNS: list rule at %d, country zone at %d — want the list first", listAt, zoneAt)
	}
}
