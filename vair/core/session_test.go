package core

import (
	"reflect"
	"testing"

	"vair/internal/link"
)

// The xray behind a tunnel gets everything sing-box decided to send through the
// VPN. A rule of its own, or a resolver, could take some of that out past the
// VPN; an open listener would carry any program's traffic into it.
func TestTheXrayBehindATunnelOnlyCarriesToTheServer(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.RoutingMode = "only_selected" // everything not listed goes direct
		s.DirectDomains = []string{"example.com"}
		s.ProxyKillSwitch = true
		s.HttpAuth, s.SocksAuth = false, false
	})
	n := configNode("xray")
	for name, nodes := range map[string][]*link.Node{"one": {n}, "chain": {configNode("xray"), n}} {
		cfg := tunSession().XrayBehindTUN(nodes, 10001, 10002)
		rules := cfg["routing"].(map[string]interface{})["rules"].([]interface{})
		if len(rules) != 1 || rules[0].(map[string]interface{})["outboundTag"] != "proxy" {
			t.Errorf("%s: rules %v, want the one that sends everything to the server", name, rules)
		}
		if cfg["dns"] != nil {
			t.Errorf("%s: resolvers of its own: %v", name, cfg["dns"])
		}
		for _, raw := range cfg["inbounds"].([]interface{}) {
			in := raw.(map[string]interface{})
			if in["settings"].(map[string]interface{})["accounts"] == nil {
				t.Errorf("%s: the %v listener takes anyone", name, in["tag"])
			}
		}
	}
}

// A session is built from the settings as they were when it was taken.
func TestASessionKeepsItsSettings(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.RoutingMode, s.DirectDomains = "proxy_all", []string{"example.com"}
		s.SocksAuth = false
	})
	s := tunSession()
	n := []*link.Node{configNode("singbox")}
	before := s.HybridTUN(n, "tun-test", 10818)
	settingsMu.Lock()
	appSettings.RoutingMode, appSettings.DirectDomains = "only_selected", nil
	appSettings.SocksAuth, appSettings.DNSLeakProtection = true, !appSettings.DNSLeakProtection
	settingsMu.Unlock()
	if after := s.HybridTUN(n, "tun-test", 10818); !reflect.DeepEqual(before, after) {
		t.Error("a setting changed after the snapshot reached the configuration")
	}
}
