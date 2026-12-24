package core

import (
	"os"
	"testing"
)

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
	listAt, zoneAt = -1, -1
	for i, r := range buildDNSBlock(true, false)["rules"].([]interface{}) {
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
