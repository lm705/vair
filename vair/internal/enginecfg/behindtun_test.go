package enginecfg

import (
	"strings"
	"testing"

	"vair/internal/link"
)

// singboxServers is one configuration of every kind sing-box carries.
var singboxServers = map[string]string{
	"Hysteria2":  rawHy2,
	"WireGuard":  rawWG,
	"TUIC":       "tuic://" + e26UUID + ":pw@192.0.2.31:443?sni=a.example.com&alpn=h3#tuic",
	"AnyTLS":     "anytls://pw@192.0.2.32:443/?sni=a.example.com#anytls",
	"Hysteria":   "hysteria://192.0.2.33:443?auth=a&peer=a.example.com&upmbps=30&downmbps=200#hy1",
	"SSH (JSON)": "",
	"SOCKS4":     "",
}

func singboxServer(t *testing.T, kind string) *link.Node {
	switch kind {
	case "SSH (JSON)":
		return jsonNode(t, `{"type":"ssh","server":"192.0.2.34","server_port":22,"user":"u","password":"p"}`)
	case "SOCKS4":
		return jsonNode(t, `{"type":"socks","version":"4","server":"192.0.2.35","server_port":1080}`)
	}
	return mustNode(t, singboxServers[kind])
}

// The sing-box behind a tunnel sends everything to the server and has no way
// around it: no direct outbound, no routing of its own, no resolver but the
// Remote DNS through the server. It listens to this computer alone, with the
// login of this launch.
func TestTheEngineBehindATunnelKnowsOnlyTheServer(t *testing.T) {
	everySession(func(name string, s *Session) {
		s.LeakProtection, s.Hop = true, Login{User: "u1", Pass: "p1"}
		s.ServerLog = "warn"
		for kind := range singboxServers {
			n := singboxServer(t, kind)
			if EngineForNode(n) != "singbox" {
				t.Fatalf("%s is not sing-box's", kind)
			}
			cfg := s.BehindTUN("singbox", []*link.Node{n}, 10001, 10002)
			if cfg == nil {
				t.Fatalf("%s: no configuration", kind)
			}
			route := cfg["route"].(map[string]interface{})
			if route["final"] != "proxy" || route["auto_detect_interface"] != true {
				t.Errorf("%s, %s: route %s", name, kind, e26ToJSON(route))
			}
			all := e26ToJSON(cfg)
			for _, no := range []string{`"direct"`, "direct.example", "77.88.8.8", `"type":"local"`, `"tun"`, "discord.media"} {
				if strings.Contains(all, no) {
					t.Errorf("%s, %s: it has %s\n%s", name, kind, no, all)
				}
			}
			for _, raw := range cfg["inbounds"].([]interface{}) {
				in := raw.(map[string]interface{})
				if in["listen"] != "127.0.0.1" || !strings.Contains(e26ToJSON(in["users"]), `"p1"`) {
					t.Errorf("%s, %s: listens as %s", name, kind, e26ToJSON(in))
				}
			}
			if asks := cfg["dns"] != nil; asks != ResolvesSites(n) {
				t.Errorf("%s, %s: has a resolver = %v", name, kind, asks)
			}
		}
	})
}

// What cannot send a name on asks the Remote DNS, whatever the tunnel is told to
// do with names: by address straight away, by name through one set by address.
func TestTheEngineBehindATunnelFindsSitesThroughTheServer(t *testing.T) {
	for remote, want := range map[string]string{
		"https://192.0.2.53/dns-query":  "https://192.0.2.53>",
		"https://dns.example/dns-query": "https://dns.example>dns-remote-name https://1.1.1.1>",
		"":                              "https://1.1.1.1>",
	} {
		for _, protect := range []bool{true, false} {
			s := &Session{Mode: "only_selected", LeakProtection: protect, Options: Options{RemoteDNS: remote}}
			for _, kind := range []string{"WireGuard", "SOCKS4"} {
				cfg := s.SingboxBehindTUN([]*link.Node{singboxServer(t, kind)}, 10001, 10002)
				if got := remoteServers(cfg); got != want {
					t.Errorf("%s, %q: %s, want %s", kind, remote, got, want)
				}
				rules := routeRules(cfg)
				if len(rules) == 0 || rules[0]["action"] != "resolve" || rules[0]["server"] != "dns-remote" {
					t.Errorf("%s, %q: %s", kind, remote, e26ToJSON(rules))
				}
			}
		}
	}
}

// Where the tunnel takes traffic in the kernel, what goes to the server is left
// there, and only there: the rule has no outbound, and whatever has come into the
// tunnel after all meets the same rules as without it.
func TestTheServersPacketsPassInTheKernel(t *testing.T) {
	everySession(func(name string, s *Session) {
		s.LeakProtection, s.MTU, s.Stack = true, 1500, "gvisor"
		s.DirectUDP = &DirectUDP{Relay: 10005, Own: 10006, Look: 10007}
		for _, dir := range []string{"", "/run/vair"} {
			s.ServerFiles, s.AutoRedirect = dir, false
			nodes := []*link.Node{mustNode(t, rawHy2)}
			plain := routeRules(s.HybridTUN(nodes, "vair0", 10001))
			s.AutoRedirect = true
			rules := routeRules(s.HybridTUN(nodes, "vair0", 10001))
			want := `{"action":"bypass","ip_cidr":["5.6.7.8/32"]}`
			if dir != "" {
				want = `{"action":"bypass","rule_set":"vpn-servers"}`
			}
			if got := e26ToJSON(rules[0]); got != want {
				t.Errorf("%s: the first rule is %s, want %s", name, got, want)
			}
			if e26ToJSON(rules[1:]) != e26ToJSON(plain) {
				t.Errorf("%s: the rest is another", name)
			}
		}
	})
}
