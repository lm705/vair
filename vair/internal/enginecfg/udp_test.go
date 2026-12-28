package enginecfg

import (
	"strings"
	"testing"

	"vair/internal/link"
)

const (
	rawHTTP  = "http://user:pass@192.0.2.20:8080#http"
	rawSOCKS = "socks5://user:pass@192.0.2.21:1080#socks"
	rawSS    = "ss://YWVzLTEyOC1nY206cGFzcw==@192.0.2.22:8388#ss"
)

// Which servers carry the programs' UDP, all of it, all but QUIC, or none.
func TestTheUDPAServerDoesNotCarry(t *testing.T) {
	const all, quic, nothing = "", `{"network":"udp","port":443}`, `{"network":"udp"}`
	vision := strings.Replace(rawVless, "#", "&flow=xtls-rprx-vision#", 1)
	for _, c := range []struct {
		name  string
		nodes []*link.Node
		want  string
	}{
		{"VLESS", []*link.Node{mustNode(t, rawVless)}, all},
		{"Vision", []*link.Node{mustNode(t, vision)}, quic},
		{"Hysteria2", []*link.Node{mustNode(t, rawHy2)}, all},
		{"WireGuard", []*link.Node{mustNode(t, rawWG)}, all},
		{"HTTP", []*link.Node{mustNode(t, rawHTTP)}, nothing},
		{"SOCKS5", []*link.Node{mustNode(t, rawSOCKS)}, all},
		{"SSH", []*link.Node{jsonNode(t, `{"type":"ssh","server":"192.0.2.23","server_port":22,"user":"u","password":"p"}`)}, nothing},
		{"SOCKS4", []*link.Node{jsonNode(t, `{"type":"socks","version":"4a","server":"192.0.2.24","server_port":1080}`)}, nothing},
		{"NaiveProxy", []*link.Node{jsonNode(t, `{"type":"naive","server":"192.0.2.25","server_port":443,"username":"u","password":"p","tls":{"enabled":true,"server_name":"a.example"}}`)}, nothing},
		{"NaiveProxy, UDP over TCP", []*link.Node{jsonNode(t, `{"type":"naive","udp_over_tcp":true,"server":"192.0.2.25","server_port":443,"username":"u","password":"p","tls":{"enabled":true,"server_name":"a.example"}}`)}, all},
		{"limited to TCP", []*link.Node{jsonNode(t, `{"type":"hysteria2","network":"tcp","server":"192.0.2.26","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example"}}`)}, nothing},
		{"Vision on sing-box", []*link.Node{jsonNode(t, `{"type":"vless","server":"192.0.2.27","server_port":443,"uuid":"`+e26UUID+`","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"a.example"}}`)}, all},
		// The last server is sent UDP as UDP, and the first one has to carry it.
		{"Shadowsocks behind HTTP", []*link.Node{mustNode(t, rawHTTP), mustNode(t, rawSS)}, nothing},
		{"Shadowsocks behind VLESS", []*link.Node{mustNode(t, rawVless), mustNode(t, rawSS)}, all},
		{"VLESS behind HTTP", []*link.Node{mustNode(t, rawHTTP), mustNode(t, rawVless)}, all},
	} {
		got := ""
		if m := uncarriedUDP(c.nodes); m != nil {
			got = e26ToJSON(m)
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The tunnel answers for what the server drops, in every routing mode: ahead of
// each rule that sends to the VPN, whatever it goes by, and for the rest where
// the rest goes there. What goes around the VPN is left alone.
func TestATunnelAnswersForUDPTheServerDrops(t *testing.T) {
	vision := strings.Replace(rawVless, "#", "&flow=xtls-rprx-vision#", 1)
	everySession(func(name string, s *Session) {
		s.LeakProtection, s.MTU, s.Stack = true, 1500, "gvisor"
		for server, want := range map[string]string{vision: `"port":443`, rawHTTP: `"network":"udp"`, rawVless: ""} {
			cfg := s.HybridTUN([]*link.Node{mustNode(t, server)}, "vair-1", 10001)
			rules := routeRules(cfg)
			answered := 0
			for i, r := range rules {
				if r["no_drop"] == true {
					answered++
				}
				if r["outbound"] != "proxy" || !carriesUDP(r["network"]) {
					continue
				}
				if before := rules[i-1]; want != "" && (before["action"] != "reject" || before["no_drop"] != true || !strings.Contains(e26ToJSON(before), want)) {
					t.Errorf("%s, %.12s: nothing answers ahead of %s", name, server, e26ToJSON(r))
				}
			}
			last := rules[len(rules)-1]
			final := cfg["route"].(map[string]interface{})["final"]
			if end := last["action"] == "reject" && last["network"] == "udp"; end != (want != "" && final == "proxy") {
				t.Errorf("%s, %.12s: the rest goes to %v and the last rule is %s", name, server, final, e26ToJSON(last))
			}
			if want == "" && answered > 0 {
				t.Errorf("%s, %.12s: %d answers for a server that carries everything", name, server, answered)
			}
		}
	})
}

// Nor can the Remote DNS be asked through such a server over UDP.
func TestTheRemoteDNSIsAskedByWhatTheServerCarries(t *testing.T) {
	for _, c := range []struct{ remote, want string }{
		{"h3://192.0.2.53/dns-query", "https"}, {"quic://192.0.2.53", "tls"}, {"udp://192.0.2.53", "tcp"},
		{"https://192.0.2.53/dns-query", "https"},
	} {
		s := &Session{Mode: "proxy_all", LeakProtection: true, DirectDNS: "77.88.8.8", MTU: 1500, Stack: "gvisor",
			Options: Options{RemoteDNS: c.remote}}
		if got := remoteServers(s.HybridTUN([]*link.Node{mustNode(t, rawHTTP)}, "vair-1", 10003)); got != c.want+"://192.0.2.53>" {
			t.Errorf("%s: %s", c.remote, got)
		}
	}
}
