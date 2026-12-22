package core

import (
	"encoding/json"
	"strings"
	"testing"
)

// What the engine dials itself is resolved by Direct DNS, and the bootstrap
// server is not in the engine's configuration at all: it resolves the VPN
// server's name, over DoH, before the engine starts. A program on "Apps
// without VPN" under FakeIP had its names sent in plain UDP to Quad9.
func TestTheEnginesOwnLookupsGoToDirectDNS(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.DNSLeakProtection, s.FakeIPDisabled, s.RoutingMode = true, false, "proxy_all"
	})
	cfg := buildHybridTUNConfig("vair-test", "203.0.113.5", 0, 0, false)
	route := cfg["route"].(map[string]interface{})
	if r := route["default_domain_resolver"].(map[string]interface{})["server"]; r != "dns-direct" {
		t.Errorf("default domain resolver %v, want dns-direct", r)
	}
	b, _ := json.Marshal(cfg["dns"])
	if strings.Contains(string(b), "dns-bootstrap") {
		t.Error("the bootstrap server is still in the engine's DNS module")
	}
	// The placeholders live seconds, not the engine's default ten minutes.
	found := false
	for _, r := range cfg["dns"].(map[string]interface{})["rules"].([]interface{}) {
		m := r.(map[string]interface{})
		if m["server"] == "dns-fakeip" {
			found = true
			if m["rewrite_ttl"] != fakeIPTTL {
				t.Errorf("FakeIP rule %v, want rewrite_ttl %d", m, fakeIPTTL)
			}
		}
	}
	if !found {
		t.Fatal("no FakeIP rule")
	}

	// The modes that tunnel only listed sites build their own DNS module.
	withProxySettings(t, func(s *AppSettings) { s.DNSLeakProtection, s.RoutingMode = true, "only_selected" })
	b, _ = json.Marshal(buildHybridTUNConfig("vair-test", "203.0.113.5", 0, 0, false)["dns"])
	if strings.Contains(string(b), "dns-bootstrap") {
		t.Error("only_selected: the bootstrap server is still in the engine's DNS module")
	}
}

// A static host whose address is not an address is left out: one such line
// stopped every TUN connection with an error about dns.servers[5].predefined.
func TestABadStaticHostIsLeftOut(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.StaticHosts = map[string]string{"pinned.example": "93.184.216.34", "broken.example": "not-an-ip", "v6.example": "2001:db8::1"}
	})
	got := staticHostsSnapshot()
	if len(got) != 2 || got["pinned.example"] == "" || got["v6.example"] == "" || got["broken.example"] != "" {
		t.Errorf("snapshot %v, want the two good lines", got)
	}
}
