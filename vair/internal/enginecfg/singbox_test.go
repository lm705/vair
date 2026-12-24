package enginecfg

import (
	"net/url"
	"strings"
	"testing"

	"vair/internal/link"
)

// QUIC is refused in the tunnel when the server the traffic leaves by does not
// carry it, and only then: the entry of a chain has no say, and neither has a
// flow that lets UDP to port 443 through.
func TestQUICIsRefusedWhereTheWayOutDoesNotCarryIt(t *testing.T) {
	vless := func(flow string) *link.Node {
		return mustNode(t, "vless://"+e26UUID+"@192.0.2.7:443?security=tls&sni=example.com&type=tcp&flow="+flow)
	}
	json := func(settings string) *link.Node {
		links, _ := link.JSONConfigsInText(`{"protocol":"vless","settings":` + settings + `,"streamSettings":{"network":"tcp","security":"tls"}}`)
		if len(links) != 1 {
			t.Fatalf("the JSON configuration was not read: %s", settings)
		}
		return mustNode(t, links[0])
	}
	trojan := mustNode(t, "trojan://"+url.QueryEscape("pw")+"@192.0.2.8:443?security=tls&sni=example.com&type=tcp")
	vision, plain := vless("xtls-rprx-vision"), vless("")
	for _, c := range []struct {
		name  string
		nodes []*link.Node
		want  bool
	}{
		{"vision", []*link.Node{vision}, true},
		{"vision that carries UDP 443", []*link.Node{vless("xtls-rprx-vision-udp443")}, false},
		{"no flow", []*link.Node{plain}, false},
		{"vision as the exit", []*link.Node{trojan, vision}, true},
		{"vision as the entry", []*link.Node{vision, trojan}, false},
		{"JSON, vnext", []*link.Node{json(`{"vnext":[{"address":"192.0.2.9","port":443,"users":[{"id":"` + e26UUID + `","encryption":"none","flow":"xtls-rprx-vision"}]}]}`)}, true},
		{"JSON, flat", []*link.Node{json(`{"address":"192.0.2.9","port":443,"id":"` + e26UUID + `","encryption":"none","flow":"xtls-rprx-vision"}`)}, true},
		{"JSON, no flow", []*link.Node{json(`{"vnext":[{"address":"192.0.2.9","port":443,"users":[{"id":"` + e26UUID + `","encryption":"none"}]}]}`)}, false},
	} {
		cfg := new(Session).HybridTUN(c.nodes, "tun-test", 10808)
		got := false
		for _, r := range cfg["route"].(map[string]interface{})["rules"].([]interface{}) {
			m, _ := r.(map[string]interface{})
			if m["network"] == "udp" && m["port"] == 443 && m["action"] == "reject" {
				got = true
			}
		}
		if got != c.want {
			t.Errorf("%s: QUIC refused = %v, want %v", c.name, got, c.want)
		}
	}
}

// On a computer that shares its connection whatever sing-box sends around the
// tunnel comes back into it: nothing may be sent there but what the routes keep
// out of the tunnel to begin with.
func TestASharedMachineSendsNothingAroundTheTunnel(t *testing.T) {
	for _, mode := range []string{"proxy_all", "bypass_countries", "only_blocked", "only_blocked_cn", "only_selected"} {
		for _, json := range []bool{false, true} {
			s := &Session{
				Mode: mode, Countries: []string{"ru"}, Order: []string{"direct", "proxy", "block"},
				Direct: []string{"direct.example", "198.51.100.0/24"}, Block: []string{"blocked.example"},
				DirectApps: []string{"bank.exe"}, BypassSites: []string{"discord.media"}, AllowLAN: true,
				JSON: json, JSONRules: []JSONRule{
					{Outbound: "direct", Domains: []string{"domain:direct.example"}},
					{Outbound: "block", Domains: []string{"domain:blocked.example"}},
				},
				Options:   Options{RemoteDNS: "https://1.1.1.1/dns-query"},
				DirectDNS: "77.88.8.8", MTU: 1500, Stack: "gvisor",
			}
			s.KeepInTunnel()
			for name, cfg := range map[string]map[string]interface{}{
				"hybrid":   s.HybridTUN([]*link.Node{mustNode(t, rawVless)}, "vair-1", 10001),
				"sing-box": s.SingboxTUN([]*link.Node{mustNode(t, rawHy2)}, "vair-1"),
			} {
				route := cfg["route"].(map[string]interface{})
				if route["final"] != "proxy" {
					t.Errorf("%s, %s: the rest goes %v", mode, name, route["final"])
				}
				server := map[string]string{"hybrid": "1.2.3.4/32", "sing-box": "5.6.7.8/32"}[name]
				for _, r := range route["rules"].([]interface{}) {
					rule := r.(map[string]interface{})
					if rule["outbound"] == "direct" && rule["ip_is_private"] != true && e26ToJSON(rule["ip_cidr"]) != `["`+server+`"]` {
						t.Errorf("%s, %s: around the tunnel: %s", mode, name, e26ToJSON(rule))
					}
				}
				all := e26ToJSON(cfg)
				if strings.Contains(all, "direct.example") || !strings.Contains(all, "blocked.example") {
					t.Errorf("%s, %s: the lists: %s", mode, name, all)
				}
				for _, r := range cfg["dns"].(map[string]interface{})["rules"].([]interface{}) {
					if rule := r.(map[string]interface{}); rule["server"] == "dns-direct" {
						t.Errorf("%s, %s: a name is asked of the Direct DNS: %s", mode, name, e26ToJSON(rule))
					}
				}
				tun := cfg["inbounds"].([]interface{})[0].(map[string]interface{})
				if out := e26ToJSON(tun["route_exclude_address"]); !strings.Contains(out, server) || !strings.Contains(out, "192.168.0.0/16") {
					t.Errorf("%s, %s: kept out of the routes: %s", mode, name, out)
				}
			}
		}
	}
	s := &Session{Mode: "proxy_all", MTU: 1500, Stack: "gvisor"}
	if tun := s.SingboxTUN([]*link.Node{mustNode(t, rawHy2)}, "vair-1")["inbounds"].([]interface{})[0].(map[string]interface{}); tun["route_exclude_address"] != nil {
		t.Errorf("the routes of an ordinary tunnel have a hole: %v", tun["route_exclude_address"])
	}
}
