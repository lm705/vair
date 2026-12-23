package core

import (
	"strings"
	"testing"
)

// Under the proxy kill-switch xray gets resolvers of its own: the system's,
// asked through the DNS Client service, are held in by the block, and every
// site it sent out directly failed with "no such host" — found live in the
// Windows VM, DPI sites and a bypass mode's direct traffic alike.
func TestXrayProxyDNSUnderTheKillSwitch(t *testing.T) {
	if !proxyBlockStopsSystemDNS {
		t.Skip("the proxy kill-switch exists on Windows only")
	}
	settingsMu.Lock()
	saved := appSettings
	appSettings.ProxyKillSwitch = true
	appSettings.DirectDNS = "77.88.8.1"
	appSettings.DPIDNS = ""
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
	withDPIRunning(t, []string{"discord.com", "1.2.3.4"})

	cfg := buildXrayConfigForNode(configNode("xray"), 10001, 10002)
	dns, ok := cfg["dns"].(map[string]interface{})
	if !ok {
		t.Fatal("no dns block under the proxy kill-switch")
	}
	// The resolvers but the system's, which are asked for local names alone.
	resolvers := func(dns map[string]interface{}) (out []interface{}) {
		for _, s := range dns["servers"].([]interface{}) {
			m, _ := s.(map[string]interface{})
			if names, _ := m["domains"].([]string); len(names) > 0 && names[0] == "domain:lan" {
				if m["skipFallback"] != true {
					t.Errorf("a system resolver is asked for more than local names: %v", m)
				}
				continue
			}
			out = append(out, s)
		}
		return out
	}
	if dns["tag"] != "vair-dns" || dns["disableFallbackIfMatch"] != true {
		t.Errorf("dns block = %v", dns)
	}
	servers := resolvers(dns)
	if len(servers) != 2 {
		t.Fatalf("servers = %v", servers)
	}
	doh := servers[0].(map[string]interface{})
	if doh["address"] != "https+local://9.9.9.9/dns-query" || doh["skipFallback"] != true {
		t.Errorf("DPI resolver = %v", doh)
	}
	if d := strings.Join(doh["domains"].([]string), ","); d != "domain:discord.com" {
		t.Errorf("DPI resolver's names = %q (an address has no name to resolve)", d)
	}
	if servers[1] != "77.88.8.1" {
		t.Errorf("direct resolver = %v", servers[1])
	}
	first := cfg["routing"].(map[string]interface{})["rules"].([]interface{})[0].(map[string]interface{})
	if tags, _ := first["inboundTag"].([]string); len(tags) != 1 || tags[0] != "vair-dns" || first["outboundTag"] != "direct" {
		t.Errorf("first rule = %v, want the engine's lookups out directly", first)
	}

	// «DNS for these sites» = Direct DNS: one resolver for everything.
	settingsMu.Lock()
	appSettings.DPIDNS = "direct"
	settingsMu.Unlock()
	if s := resolvers(xrayDNSForProxy()); len(s) != 1 || s[0] != "77.88.8.1" {
		t.Errorf("servers with Direct DNS for the bypass sites = %v", s)
	}
	settingsMu.Lock()
	appSettings.DPIDNS = "google"
	settingsMu.Unlock()
	if s := resolvers(xrayDNSForProxy()); s[0].(map[string]interface{})["address"] != "https+local://8.8.8.8/dns-query" {
		t.Errorf("Google DoH = %v", s[0])
	}

	// No bypass running: only the direct resolver.
	withDPIRunning(t, nil)
	if s := resolvers(xrayDNSForProxy()); len(s) != 1 {
		t.Errorf("servers without the bypass = %v", s)
	}

	// Without the kill-switch nothing changes: xray asks the system.
	settingsMu.Lock()
	appSettings.ProxyKillSwitch = false
	settingsMu.Unlock()
	cfg = buildXrayConfigForNode(configNode("xray"), 10001, 10002)
	if _, ok := cfg["dns"]; ok {
		t.Error("a dns block without the kill-switch")
	}
	for _, r := range cfg["routing"].(map[string]interface{})["rules"].([]interface{}) {
		if m, _ := r.(map[string]interface{}); m != nil && m["inboundTag"] != nil {
			t.Errorf("an inbound rule without the kill-switch: %v", m)
		}
	}
}

// "System" Direct DNS under the block: the system's resolvers, asked by the
// engine itself — never "localhost", which is the DNS Client again.
func TestXrayProxyDNSSystemResolvers(t *testing.T) {
	if !proxyBlockStopsSystemDNS {
		t.Skip("the proxy kill-switch exists on Windows only")
	}
	settingsMu.Lock()
	saved := appSettings
	appSettings.ProxyKillSwitch = true
	appSettings.DirectDNS = "system"
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
	withDPIRunning(t, nil)

	for _, s := range xrayDNSForProxy()["servers"].([]interface{}) {
		a, _ := s.(string)
		if a == "" || a == "localhost" || strings.Contains(a, "://") {
			t.Errorf("server %v: want a plain address", s)
		}
	}
}
