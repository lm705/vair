package enginecfg

import (
	"net/url"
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
