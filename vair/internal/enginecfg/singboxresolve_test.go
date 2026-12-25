package enginecfg

import (
	"encoding/base64"
	"net"
	"slices"
	"strings"
	"testing"

	"vair/internal/link"
)

func jsonNode(t *testing.T, outbound string) *link.Node {
	t.Helper()
	return mustNode(t, "vair-json://"+base64.RawURLEncoding.EncodeToString([]byte(outbound))+"#J")
}

func routeRules(cfg map[string]interface{}) []map[string]interface{} {
	var out []map[string]interface{}
	for _, r := range cfg["route"].(map[string]interface{})["rules"].([]interface{}) {
		out = append(out, r.(map[string]interface{}))
	}
	return out
}

// refusesNoAddress is the rule after a lookup, for a name the server blocks.
const refusesNoAddress = `{"action":"reject","ip_cidr":["0.0.0.0/32","::/128"]}`

// everySession is a session in every routing mode, by lists and by JSON rules,
// with a site sent through the VPN by its port alone.
func everySession(each func(name string, s *Session)) {
	for _, mode := range []string{"proxy_all", "bypass_countries", "only_blocked", "only_blocked_cn", "only_selected"} {
		for _, json := range []bool{false, true} {
			name := mode
			if json {
				name += ", JSON rules"
			}
			each(name, &Session{
				Options: Options{RemoteDNS: "https://1.1.1.1/dns-query"},
				Mode:    mode, Countries: []string{"ru"},
				Direct: []string{"direct.example"}, Proxy: []string{"vpn.example", "port:8443"},
				JSON: json, JSONRules: []JSONRule{
					{Outbound: "direct", Domains: []string{"domain:direct.example"}},
					{Outbound: "proxy", Domains: []string{"domain:vpn.example"}, Port: "8443"},
				},
				BypassSites: []string{"discord.media"}, AllowLAN: true,
				CheckURL: "https://check.example/204", DirectDNS: "77.88.8.8",
			})
		}
	}
}

// WireGuard is sent packets and SOCKS4 addresses: sing-box looks the sites'
// names up itself, and has to do it through the VPN. It asked the system.
func TestSitesTheEngineLooksUpAreAskedThroughTheVPN(t *testing.T) {
	socks := func(v string) *link.Node {
		return jsonNode(t, `{"type":"socks","server":"192.0.2.9","server_port":1080,"version":"`+v+`"}`)
	}
	wg, hy2 := mustNode(t, rawWG), mustNode(t, rawHy2)
	for _, c := range []struct {
		name  string
		nodes []*link.Node
		want  bool
	}{
		{"WireGuard", []*link.Node{wg}, true},
		{"a chain that ends in WireGuard", []*link.Node{hy2, wg}, true},
		{"SOCKS4", []*link.Node{socks("4")}, true},
		{"a chain that starts with WireGuard", []*link.Node{wg, hy2}, false},
		{"Hysteria2", []*link.Node{hy2}, false},
		{"SOCKS4a", []*link.Node{socks("4a")}, false},
		{"SOCKS5", []*link.Node{socks("5")}, false},
	} {
		everySession(func(mode string, s *Session) {
			cfg := s.SingboxProxy(c.nodes, 10001, 10002)
			rules, lookups, through := routeRules(cfg), 0, 0
			for i, r := range rules {
				if r["server"] == "dns-remote" {
					lookups++
				}
				if r["outbound"] != "proxy" {
					continue
				}
				through++
				if !c.want {
					continue
				}
				if got := e26ToJSON(rules[i-1]); got != refusesNoAddress {
					t.Errorf("%s, %s: ahead of %s there is %s", c.name, mode, e26ToJSON(r), got)
				}
				before := map[string]interface{}{}
				for k, v := range rules[i-2] {
					before[k] = v
				}
				if before["action"] != "resolve" || before["server"] != "dns-remote" {
					t.Errorf("%s, %s: no lookup ahead of %s", c.name, mode, e26ToJSON(r))
				}
				delete(before, "action")
				delete(before, "server")
				before["outbound"] = "proxy"
				if e26ToJSON(before) != e26ToJSON(r) {
					t.Errorf("%s, %s: the lookup is for %s, the rule for %s", c.name, mode, e26ToJSON(before), e26ToJSON(r))
				}
			}
			if through == 0 {
				t.Fatalf("%s, %s: nothing goes through the VPN", c.name, mode)
			}
			if cfg["route"].(map[string]interface{})["final"] == "proxy" {
				through++
				if last := e26ToJSON(rules[len(rules)-2:]); c.want && last != `[{"action":"resolve","server":"dns-remote"},`+refusesNoAddress+`]` {
					t.Errorf("%s, %s: the last rules are %s", c.name, mode, last)
				}
			}
			if want := map[bool]int{true: through}[c.want]; lookups != want {
				t.Errorf("%s, %s: %d lookups through the VPN, want %d", c.name, mode, lookups, want)
			}
			remote := 0
			for _, raw := range cfg["dns"].(map[string]interface{})["servers"].([]interface{}) {
				if m := raw.(map[string]interface{}); m["tag"] == "dns-remote" {
					remote++
					if m["detour"] != "proxy" {
						t.Errorf("%s, %s: the remote server is asked outside the VPN: %s", c.name, mode, e26ToJSON(m))
					}
				}
			}
			if c.want && remote != 1 {
				t.Errorf("%s, %s: %d remote servers", c.name, mode, remote)
			}
		})
	}
}

// The other devices' proxy in a tunnel is handed names as well.
func TestATunnelsProxyLooksNamesUpWhereTheyBelong(t *testing.T) {
	s := &Session{Mode: "only_selected", Proxy: []string{"port:8443"}, BypassSites: []string{"discord.media"},
		LeakProtection: true, DirectDNS: "77.88.8.8", MTU: 1500, Stack: "gvisor"}
	wg := []*link.Node{mustNode(t, rawWG)}
	if all := e26ToJSON(routeRules(s.SingboxTUN(wg, "vair-1"))); strings.Contains(all, `"resolve"`) {
		t.Errorf("a tunnel without the proxy looks names up: %s", all)
	}
	s.Share = &Share{Bind: "0.0.0.0", HTTPPort: 10001, SOCKSPort: 10002}
	all := e26ToJSON(routeRules(s.SingboxTUN(wg, "vair-1")))
	for _, want := range []string{
		`{"action":"resolve","port":[8443],"server":"dns-remote"}`,
		`{"action":"resolve","domain_suffix":["discord.media"],"server":"dns-dpi"}`,
		`"local","home","internal"`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %s in\n%s", want, all)
		}
	}
}

// remoteServers are the DNS servers of cfg that are asked through the VPN, and
// whom each asks for its own name.
func remoteServers(cfg map[string]interface{}) string {
	var out []string
	for _, raw := range cfg["dns"].(map[string]interface{})["servers"].([]interface{}) {
		if m := raw.(map[string]interface{}); m["detour"] == "proxy" {
			by, _ := m["domain_resolver"].(string)
			out = append(out, m["type"].(string)+"://"+m["server"].(string)+">"+by)
		}
	}
	return strings.Join(out, " ")
}

// A server set by its name has to be found first. Where the engine does that
// itself it came back to the server being looked for: "DNS query loopback", and
// no site opened.
func TestARemoteDNSSetByNameIsFoundThroughTheVPN(t *testing.T) {
	const byName, byAddress = "https://dns.example/dns-query", "https://192.0.2.53/dns-query"
	for _, c := range []struct{ raw, remote, want string }{
		{rawWG, byName, "https://dns.example>dns-remote-name https://1.1.1.1>"},
		{rawWG, byAddress, "https://192.0.2.53>"},
		{rawHy2, byName, "https://dns.example>"}, // its server is sent the name
	} {
		s := &Session{Mode: "proxy_all", LeakProtection: true, DirectDNS: "77.88.8.8", MTU: 1500, Stack: "gvisor",
			Options: Options{RemoteDNS: c.remote}}
		nodes := []*link.Node{mustNode(t, c.raw)}
		if got := remoteServers(s.SingboxTUN(nodes, "vair-1")); got != c.want {
			t.Errorf("a tunnel over %.12s, %s: %s, want %s", c.raw, c.remote, got, c.want)
		}
		if c.raw != rawWG {
			continue
		}
		if got := remoteServers(s.SingboxProxy(nodes, 10001, 10002)); got != c.want {
			t.Errorf("a proxy session over %.12s, %s: %s, want %s", c.raw, c.remote, got, c.want)
		}
	}
}

// The Remote DNS the user picked gives the addresses that are connected to. With
// FakeIP on it was asked for none: the name went on to the VPN server, and an
// ad-blocking resolver blocked nothing. Without FakeIP xray read the name out of
// the handshake and sent that on.
func TestThePickedRemoteDNSAnswers(t *testing.T) {
	const picked = "https://dns.example/dns-query"
	for _, c := range []struct {
		remote, mode string
		protect      bool
		want         bool
	}{
		{"", "proxy_all", true, false},
		{DefaultRemoteDNS, "proxy_all", true, false},
		{picked, "proxy_all", true, true},
		{picked, "bypass_countries", true, true},
		{picked, "proxy_all", false, false}, // the system is asked
		{picked, "only_selected", false, true},
	} {
		for _, fake := range []bool{false, true} {
			s := &Session{Mode: c.mode, Countries: []string{"ru"}, Proxy: []string{"vpn.example"}, LeakProtection: c.protect,
				FakeIP: fake, DirectDNS: "77.88.8.8", MTU: 1500, Stack: "gvisor", Options: Options{RemoteDNS: c.remote}}
			vless, hy2 := []*link.Node{mustNode(t, rawVless)}, []*link.Node{mustNode(t, rawHy2)}
			for name, cfg := range map[string]map[string]interface{}{
				"over xray": s.HybridTUN(vless, "vair-1", 10003), "over sing-box": s.SingboxTUN(hy2, "vair-1"),
			} {
				rules := routeRules(cfg)
				asked := strings.Contains(e26ToJSON(rules), `"server":"dns-remote"},`+refusesNoAddress)
				if asked != c.want {
					t.Errorf("%s, %q, %s, protection %v, FakeIP %v: the names are looked up = %v", name, c.remote, c.mode, c.protect, fake, asked)
				}
			}
			read := strings.Contains(e26ToJSON(s.XrayBehindTUN(vless, 10001, 10002)["inbounds"]), "sniffing")
			if read == c.want {
				t.Errorf("%q, %s, protection %v: xray reads the names = %v", c.remote, c.mode, c.protect, read)
			}
		}
	}
}

// A server that refuses QUIC refuses the Remote DNS's too.
func TestRemoteDNSOverHTTP3WhereQUICDoesNotPass(t *testing.T) {
	vision := strings.Replace(rawVless, "#", "&flow=xtls-rprx-vision#", 1)
	for _, c := range []struct{ raw, remote, want string }{
		{vision, "h3://192.0.2.53/dns-query", "https://192.0.2.53>"},
		{vision, "h3://192.0.2.53:8443/dns-query", "h3://192.0.2.53>"},
		{rawVless, "h3://192.0.2.53/dns-query", "h3://192.0.2.53>"},
	} {
		s := &Session{Mode: "proxy_all", LeakProtection: true, DirectDNS: "77.88.8.8", MTU: 1500, Stack: "gvisor",
			Options: Options{RemoteDNS: c.remote}}
		if got := remoteServers(s.HybridTUN([]*link.Node{mustNode(t, c.raw)}, "vair-1", 10003)); got != c.want {
			t.Errorf("%s: %s, want %s", c.remote, got, c.want)
		}
	}
}

// A test goes to the server it is a test of. sing-box took the first outbound,
// and with WireGuard, an endpoint, that was the direct one: a server that is not
// there answered in 56 ms.
func TestATestGoesToTheServer(t *testing.T) {
	for _, raw := range []string{rawWG, rawHy2} {
		for remote, server := range map[string]string{
			"https://9.9.9.9/dns-query": "9.9.9.9",
			"tls://dns.example":         "1.1.1.1", // a name would be asked of the system first
			"":                          "1.1.1.1",
		} {
			cfg := (&Options{RemoteDNS: remote}).SingboxTest(mustNode(t, raw), 10001)
			route := cfg["route"].(map[string]interface{})
			if route["final"] != "proxy" {
				t.Fatalf("%.12s: the test goes %v", raw, route["final"])
			}
			dns, _ := cfg["dns"].(map[string]interface{})
			if raw == rawHy2 {
				if dns != nil || route["rules"] != nil {
					t.Errorf("Hysteria2 is given a resolver: %s", e26ToJSON(cfg))
				}
				continue
			}
			if got := e26ToJSON(route["rules"]); got != `[{"action":"resolve","server":"dns-remote"},`+refusesNoAddress+`]` {
				t.Errorf("rules = %s", got)
			}
			servers := dns["servers"].([]interface{})
			if m := servers[0].(map[string]interface{}); len(servers) != 1 || m["server"] != server || m["detour"] != "proxy" {
				t.Errorf("remote %q: servers = %s", remote, e26ToJSON(servers))
			}
		}
	}
}

// Under the proxy kill-switch sing-box asks for the names of what goes out
// directly itself, as xray does: the bypass's sites of «DNS for these sites»,
// the rest of the Direct DNS. It asked the system about both.
func TestDirectNamesOfAProxySession(t *testing.T) {
	hy2 := []*link.Node{mustNode(t, rawHy2)}
	everySession(func(mode string, s *Session) {
		build := func() (resolver interface{}, rules string) {
			cfg := s.SingboxProxy(hy2, 10001, 10002)
			return cfg["route"].(map[string]interface{})["default_domain_resolver"], e26ToJSON(routeRules(cfg))
		}
		const lookup, direct = `{"action":"resolve","domain_suffix":["discord.media"],"server":"dns-dpi"}`, `{"domain_suffix":["discord.media"],"outbound":"direct"}`
		if resolver, rules := build(); resolver != "dns-local" || strings.Contains(rules, "dns-dpi") {
			t.Errorf("%s: resolver %v, rules %s", mode, resolver, rules)
		}
		s.EngineResolves = true
		if resolver, rules := build(); resolver != "dns-direct" || !strings.Contains(rules, lookup+","+direct) {
			t.Errorf("%s under the kill-switch: resolver %v, rules %s", mode, resolver, rules)
		}
		s.BypassDNS = "direct"
		if resolver, rules := build(); resolver != "dns-direct" || strings.Contains(rules, "dns-dpi") {
			t.Errorf("%s, Direct DNS for the bypass's sites: resolver %v, rules %s", mode, resolver, rules)
		}
	})
}

// "printer.lan" at the local proxy is the local network's, whichever engine is
// behind it. The VPN server was asked for it.
func TestLocalNamesStayInTheLocalNetwork(t *testing.T) {
	s := &Session{Mode: "proxy_all", AllowLAN: true, DirectDNS: "77.88.8.8", EngineResolves: true, SystemDNS: []string{"192.168.1.1"}}
	var local, private = -1, -1
	for i, r := range routeRules(s.SingboxProxy([]*link.Node{mustNode(t, rawHy2)}, 10001, 10002)) {
		if names, _ := r["domain_suffix"].([]string); len(names) > 0 && names[0] == "lan" && r["action"] == "resolve" && r["server"] == "dns-local" {
			local = i
		}
		if r["ip_is_private"] == true && r["outbound"] == "direct" {
			private = i
		}
	}
	if local < 0 || private < local {
		t.Errorf("sing-box: the lookup is rule %d, the private addresses rule %d", local, private)
	}
	cfg := s.Xray([]*link.Node{mustNode(t, rawVless)}, 10001, 10002)
	if all := e26ToJSON(cfg["routing"]); !strings.Contains(all, `{"domain":["domain:lan","domain:local",`) {
		t.Errorf("xray sends local names to the server: %s", all)
	}
	servers := cfg["dns"].(map[string]interface{})["servers"].([]interface{})
	if m, _ := servers[0].(map[string]interface{}); m["address"] != "192.168.1.1" || m["skipFallback"] != true || servers[1] != "77.88.8.8" {
		t.Errorf("xray's resolvers = %s", e26ToJSON(servers))
	}
}

// The router is not asked for the name of the tunnel's own address: the
// question tells it there is a VPN here.
func TestTheTunnelsOwnAddressIsNotLookedUpOutside(t *testing.T) {
	for _, dns := range []bool{true, false} {
		s := &Session{Mode: "proxy_all", AllowLAN: true, LeakProtection: dns, DirectDNS: "77.88.8.8", Options: Options{RemoteDNS: "https://1.1.1.1/dns-query"}}
		cfg := s.SingboxTUN([]*link.Node{mustNode(t, rawHy2)}, "vair0")
		rules := cfg["dns"].(map[string]interface{})["rules"].([]interface{})
		for name, inside := range map[string]bool{
			"1.0.19.172.in-addr.arpa": true, "2.0.19.172.in-addr.arpa": true, "9.0.18.198.in-addr.arpa": true,
			ReverseName(net.ParseIP("fdfe:dcba:9876::2")): true, ReverseName(net.ParseIP("fc00::9")): true,
			"5.0.19.172.in-addr.arpa": false, "1.1.168.192.in-addr.arpa": false, ReverseName(net.ParseIP("fd00::1")): false,
		} {
			for _, raw := range rules {
				r := raw.(map[string]interface{})
				zones, _ := r["domain_suffix"].([]string)
				if !slices.ContainsFunc(zones, func(z string) bool { return name == z || strings.HasSuffix(name, "."+z) }) {
					continue
				}
				if got := r["rcode"] == "NXDOMAIN"; got != inside {
					t.Errorf("leak protection %v, %s: answered here = %v, want %v", dns, name, got, inside)
				}
				break
			}
		}
	}
}
