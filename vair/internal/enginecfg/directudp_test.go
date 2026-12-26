package enginecfg

import (
	"maps"
	"strings"
	"testing"

	"vair/internal/link"
)

var testRelay = &DirectUDP{Relay: 20001, Own: 20002, Look: 20003}

// relayRule is the rule for UDP that goes ahead of rule, "" for none.
func relayRule(free string, rule map[string]interface{}) string {
	conditions := maps.Clone(rule)
	delete(conditions, "outbound")
	parts := `{"network":"udp"}`
	if len(conditions) > 0 {
		parts += "," + e26ToJSON(conditions)
	}
	return `{"mode":"and","outbound":"direct-udp","rules":[` + parts + `,{"invert":true,"process_path_regex":` + free + `}],"type":"logical"}`
}

// Whatever sends a connection out directly, in a tunnel of either engine and in
// a proxy session, sends its UDP to the relay: by the same conditions, right
// ahead of it. What comes back to be sent out is the first rule of all.
func TestDirectUDPGoesToTheRelay(t *testing.T) {
	free := `["(?i)^C:[/\\\\]e[/\\\\]xray\\.exe$","(?i)[/\\\\]bank\\.exe$"]`
	check := func(name string, s *Session, build func() map[string]interface{}) {
		t.Helper()
		s.Engines = []string{`C:\e\xray.exe`}
		s.Hop = Login{"u", "p"}
		s.DirectUDP = nil
		without := e26ToJSON(build())
		s.DirectUDP = testRelay
		cfg := build()
		rules := routeRules(cfg)
		if got := e26ToJSON(rules[0]); got != `{"inbound":["udp-own"],"outbound":"direct"}` {
			t.Errorf("%s: what the relay sends back begins with %s", name, got)
		}
		relayed := 0
		for i, r := range rules[1:] {
			if r["outbound"] != "direct" || namesProgram(r) {
				continue
			}
			relayed++
			if got, want := e26ToJSON(rules[i]), relayRule(free, r); got != want {
				t.Errorf("%s: ahead of %s is\n%s, want\n%s", name, e26ToJSON(r), got, want)
			}
		}
		if cfg["route"].(map[string]interface{})["final"] == "direct" {
			relayed++
			if got, want := e26ToJSON(rules[len(rules)-1]), relayRule(free, nil); got != want {
				t.Errorf("%s: the rest goes directly, and the last rule is %s", name, got)
			}
		}
		all := e26ToJSON(cfg)
		if relayed == 0 || strings.Count(all, `"outbound":"direct-udp"`) != relayed {
			t.Errorf("%s: %d direct rules, %d to the relay", name, relayed, strings.Count(all, `"outbound":"direct-udp"`))
		}
		for _, want := range []string{
			`{"listen":"127.0.0.1","listen_port":20002,"tag":"udp-own","type":"socks","users":[{"password":"p","username":"u"}]}`,
			`{"listen":"127.0.0.1","listen_port":20003,"tag":"udp-look","type":"socks","users":[{"password":"p","username":"u"}]}`,
			`{"network":"udp","password":"p","server":"127.0.0.1","server_port":20001,"tag":"direct-udp","type":"socks","username":"u"}`,
		} {
			if !strings.Contains(all, want) {
				t.Errorf("%s: no %s", name, want)
			}
		}
		s.DirectUDP = nil
		if e26ToJSON(build()) != without || strings.Contains(without, "udp-own") {
			t.Errorf("%s: without a relay the configuration is another one", name)
		}
	}
	for _, ipv6 := range []string{IPv6Blocked, IPv6Direct} {
		everyTunnel(t, ipv6, func(name, _ string, s *Session, cfg map[string]interface{}) {
			vless, hy2 := []*link.Node{mustNode(t, rawVless)}, []*link.Node{mustNode(t, rawHy2)}
			if strings.HasSuffix(name, "hybrid") {
				check(name, s, func() map[string]interface{} { return s.HybridTUN(vless, "vair-1", 10001) })
				return
			}
			check(name, s, func() map[string]interface{} { return s.SingboxTUN(hy2, "vair-1") })
			check(name+" proxy", s, func() map[string]interface{} { return s.SingboxProxy(hy2, 10001, 10002) })
		})
	}
}

// The same in xray, whose own DNS queries stay where they were.
func TestDirectUDPGoesToTheRelayInXray(t *testing.T) {
	everySession(func(name string, s *Session) {
		s.Hop, s.DirectUDP, s.EngineResolves = Login{"u", "p"}, testRelay, true
		cfg := s.Xray([]*link.Node{mustNode(t, rawVless)}, 10808, 10809)
		rules := xrayRoutingRules(cfg)
		if got := e26ToJSON(rules[0]); got != `{"inboundTag":["udp-own"],"outboundTag":"direct","type":"field"}` {
			t.Errorf("%s: what the relay sends back begins with %s", name, got)
		}
		relayed := 0
		for i, raw := range rules[1:] {
			r := maps.Clone(raw.(map[string]interface{}))
			if r["outboundTag"] != "direct" {
				continue
			}
			if e26ToJSON(r["inboundTag"]) == `["`+xrayDNSTag+`"]` {
				if e26ToJSON(rules[i]) != e26ToJSON(rules[0]) {
					t.Errorf("%s: the engine's own DNS goes to the relay", name)
				}
				continue
			}
			relayed++
			r["network"], r["outboundTag"] = "udp", "direct-udp"
			if got, want := e26ToJSON(rules[i]), e26ToJSON(r); got != want {
				t.Errorf("%s: ahead of a direct rule is\n%s, want\n%s", name, got, want)
			}
		}
		if relayed == 0 {
			t.Errorf("%s: nothing goes directly", name)
		}
		if all := e26ToJSON(cfg["inbounds"]); !strings.Contains(all, `"port":20002`) || !strings.Contains(all, `"port":20003,"protocol":"socks","settings":{"accounts":[{"pass":"p","user":"u"}],"auth":"password","udp":true},"sniffing":`) {
			t.Errorf("%s: the listeners are %s", name, all)
		}
	})
}

// A rule with a program in it cannot be asked about by the relay, which is not
// that program: its sockets keep the first address. A program all of whose
// traffic goes directly does not need the relay.
func TestProgramsInTheRulesAndTheRelay(t *testing.T) {
	s := &Session{Mode: "proxy_all", AllowLAN: true, DirectUDP: testRelay, JSON: true, JSONRules: []JSONRule{
		{Outbound: "direct", Processes: []string{"free"}},
		{Outbound: "direct", Processes: []string{"half"}, IPs: []string{"192.0.2.0/24"}},
		{Outbound: "proxy", Processes: []string{"game"}},
	}}
	got := e26ToJSON(s.SingboxProxy([]*link.Node{mustNode(t, rawHy2)}, 10001, 10002)["route"])
	free, half, game := `["(?i)[/\\\\]free(\\.exe)?$"]`, `["(?i)[/\\\\]half(\\.exe)?$"]`, `["(?i)[/\\\\]game(\\.exe)?$"]`
	for _, want := range []string{
		`{"outbound":"direct","process_path_regex":` + free + `},{"mode":"and","outbound":"direct-udp-held","rules":[{"network":"udp"},{"ip_cidr":["192.0.2.0/24"],"process_path_regex":` + half + `}],"type":"logical"},{"ip_cidr":["192.0.2.0/24"],"outbound":"direct","process_path_regex":` + half + `}`,
		`{"mode":"and","outbound":"direct-udp-held","rules":[{"network":"udp"},{"ip_is_private":true},{"process_path_regex":` + game + `}],"type":"logical"},{"mode":"and","outbound":"direct-udp","rules":[{"network":"udp"},{"ip_is_private":true},{"invert":true,"process_path_regex":` + free + `}],"type":"logical"},{"ip_is_private":true,"outbound":"direct"}`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s\nin %s", want, got)
		}
	}
}

func TestLogLinesOfTheRelay(t *testing.T) {
	for _, c := range []struct {
		engine, line, want string
		told               bool
	}{
		{"singbox", "router: match[7] network=udp && domain_suffix=[a.example b.example] && !(process_path_regex=[x y]) => route(direct-udp)", "router: match[7] domain_suffix=[a.example b.example] => route(direct)", true},
		{"singbox", "router: match[7] network=udp && ip_cidr=192.0.2.0/24 => route(direct-udp)", "router: match[7] ip_cidr=192.0.2.0/24 => route(direct)", true},
		{"singbox", "router: match[7] network=udp && ip_cidr=192.0.2.0/24 && process_path_regex=x => route(direct-udp-held)", "router: match[7] ip_cidr=192.0.2.0/24 => route(direct)", true},
		{"singbox", "router: match[0] inbound=udp-own => route(direct)", "", false},
		{"singbox", "router: match[3] domain_suffix=udp.example => route(direct)", "router: match[3] domain_suffix=udp.example => route(direct)", true},
		{"xray", "accepted udp:192.0.2.1:53 [socks -> direct-udp]", "accepted udp:192.0.2.1:53 [socks -> direct]", true},
		{"xray", "accepted udp:192.0.2.1:53 [udp-own -> direct]", "", false},
	} {
		if got, told := RuleOfLogLine(c.engine, c.line); told != c.told || told && got != c.want {
			t.Errorf("%s\nread as %q, %v", c.line, got, told)
		}
	}
}
