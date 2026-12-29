package enginecfg

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"vair/internal/link"
)

var testRelay = &DirectUDP{Relay: 20001, Own: 20002, Look: 20003}

// relayRule is the rule for UDP that goes ahead of rule, nil for none; more are other
// conditions of it.
func relayRule(tag string, rule map[string]interface{}, more ...string) string {
	conditions := maps.Clone(rule)
	delete(conditions, "outbound")
	parts := []string{`{"network":"udp"}`}
	if len(conditions) > 0 {
		parts = append(parts, e26ToJSON(conditions))
	}
	return `{"mode":"and","outbound":"` + tag + `","rules":[` + strings.Join(append(parts, more...), ",") + `],"type":"logical"}`
}

// Whatever sends a connection out directly, in a tunnel of either engine and in
// a proxy session, sends its UDP to the relay: by the same conditions, right
// ahead of it. A program without VPN has a login of its own there, for the relay to ask
// in a tunnel whose each datagram is. What comes back to be sent out is the first rule
// of all.
func TestDirectUDPGoesToTheRelay(t *testing.T) {
	bank := `"process_path_regex":["(?i)[/\\\\]bank\\.exe$"]}`
	check := func(name string, s *Session, build func() map[string]interface{}) {
		t.Helper()
		proxy := strings.HasSuffix(name, "proxy")
		s.Engines = []string{`C:\e\xray.exe`}
		s.Hop, s.SingboxLog = Login{"u", "p"}, "warn"
		s.DirectUDP = nil
		without := e26ToJSON(build())
		s.DirectUDP = &DirectUDP{Relay: 20001, Own: 20002, Look: 20003}
		cfg := build()
		rules := routeRules(cfg)
		if got := e26ToJSON(rules[0]); got != `{"inbound":["udp-own"],"outbound":"direct"}` {
			t.Errorf("%s: what the relay sends back begins with %s", name, got)
		}
		var want []string
		general := func(r map[string]interface{}) {
			if proxy {
				want = append(want, relayRule("direct-udp", r, `{"invert":true,`+bank))
			} else {
				want = append(want, relayRule("direct-udp-1", r, "{"+bank), relayRule("direct-udp", r))
			}
		}
		relayed := 0
		for _, r := range rules[1:] {
			own := e26ToJSON(r)
			if strings.Contains(own, `"outbound":"direct-udp`) {
				relayed++
				if len(want) == 0 || want[0] != own {
					want = append(want, own) // told below
				}
				continue
			}
			if r["outbound"] == "direct" {
				before := want
				want = nil
				switch {
				case !namesProgram(r):
					general(r)
				case proxy:
				case strings.Contains(own, "xray"):
					want = append(want, relayRule("direct-udp", r))
				case strings.Contains(own, "Discord"):
					want = append(want, relayRule("direct-udp-2", r))
				default:
					want = append(want, relayRule("direct-udp-1", r))
				}
				if !slices.Equal(before, want) {
					t.Errorf("%s: ahead of %s is\n%s, want\n%s", name, own, strings.Join(before, "\n"), strings.Join(want, "\n"))
				}
			} else if len(want) > 0 {
				t.Errorf("%s: ahead of %s is %s", name, own, want)
			}
			want = nil
		}
		if cfg["route"].(map[string]interface{})["final"] == "direct" {
			last := want
			want = nil
			general(nil)
			if !slices.Equal(last, want) {
				t.Errorf("%s: the rest goes directly, and the last rules are %s", name, last)
			}
		} else if len(want) > 0 {
			t.Errorf("%s: the last rules are %s", name, want)
		}
		if relayed == 0 {
			t.Errorf("%s: nothing goes to the relay", name)
		}
		all := e26ToJSON(cfg)
		for _, want := range []string{
			`{"listen":"127.0.0.1","listen_port":20002,"tag":"udp-own","type":"socks","users":[{"password":"p","username":"u"}]}`,
			`{"listen":"127.0.0.1","listen_port":20003,"tag":"udp-look","type":"socks","users":[{"password":"p","username":"u"}]}`,
			`{"network":"udp","password":"p","server":"127.0.0.1","server_port":20001,"tag":"direct-udp","type":"socks","username":"u"}`,
		} {
			if !strings.Contains(all, want) {
				t.Errorf("%s: no %s", name, want)
			}
		}
		login := `{"network":"udp","password":"p","server":"127.0.0.1","server_port":20001,"tag":"direct-udp-1","type":"socks","username":"u-1"}`
		level := map[bool]string{true: "warn", false: "info"}[proxy]
		if strings.Contains(all, login) == proxy || cfg["log"].(map[string]interface{})["level"] != level {
			t.Errorf("%s: the program without VPN has no login of its own, or the log is not at %q", name, level)
		}
		for i, o := range s.DirectUDP.Owners() {
			if proxy || i > 1 || !o.All || o.Held || o.Not || !strings.Contains(o.Programs[0], []string{"bank", "Discord"}[i]) {
				t.Errorf("%s: owner %d is %+v", name, i+1, o)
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
// that program: its sockets keep the first address. Behind a proxy a program all of
// whose traffic goes directly does not need the relay; in a tunnel each group of
// programs has a login of its own.
func TestProgramsInTheRulesAndTheRelay(t *testing.T) {
	s := &Session{Mode: "proxy_all", AllowLAN: true, JSON: true, Engines: []string{`C:\e\xray.exe`}, JSONRules: []JSONRule{
		{Outbound: "direct", Processes: []string{"free"}},
		{Outbound: "direct", Processes: []string{"half"}, IPs: []string{"192.0.2.0/24"}},
		{Outbound: "proxy", Processes: []string{"game"}},
	}}
	free, half, game := `["(?i)[/\\\\]free(\\.exe)?$"]`, `["(?i)[/\\\\]half(\\.exe)?$"]`, `["(?i)[/\\\\]game(\\.exe)?$"]`
	udp := func(tag, conditions string) string {
		return `{"mode":"and","outbound":"` + tag + `","rules":[{"network":"udp"},` + conditions + `],"type":"logical"},`
	}
	has := func(cfg map[string]interface{}, wants ...string) {
		t.Helper()
		got := e26ToJSON(cfg["route"])
		for _, want := range wants {
			if !strings.Contains(got, want) {
				t.Errorf("no %s\nin %s", want, got)
			}
		}
	}
	s.DirectUDP = &DirectUDP{Relay: 20001, Own: 20002, Look: 20003}
	has(s.SingboxProxy([]*link.Node{mustNode(t, rawHy2)}, 10001, 10002),
		`{"outbound":"direct","process_path_regex":`+free+`},`+udp("direct-udp-1", `{"ip_cidr":["192.0.2.0/24"],"process_path_regex":`+half+`}`)+`{"ip_cidr":["192.0.2.0/24"],"outbound":"direct","process_path_regex":`+half+`}`,
		udp("direct-udp-1", `{"ip_is_private":true},{"process_path_regex":`+game+`}`)+udp("direct-udp", `{"ip_is_private":true},{"invert":true,"process_path_regex":`+free+`}`)+`{"ip_is_private":true,"outbound":"direct"}`)
	if o := s.DirectUDP.Owners(); len(o) != 1 || !reflect.DeepEqual(o[0], UDPOwner{Held: true}) {
		t.Errorf("behind a proxy the owners are %+v", o)
	}

	s.DirectUDP = &DirectUDP{Relay: 20001, Own: 20002, Look: 20003}
	cfg := s.HybridTUN([]*link.Node{mustNode(t, rawVless)}, "vair-1", 10001)
	tags := map[string]string{}
	for i, o := range s.DirectUDP.Owners() {
		tags[fmt.Sprintf("all %v held %v not %v of %d", o.All, o.Held, o.Not, len(o.Programs))+" "+o.Programs[0][len(`(?i)[/\\]`):][:4]] = OwnerTag(i)
	}
	of := func(owner string) string {
		tag := tags[owner]
		if tag == "" {
			t.Errorf("no owner %s in %v", owner, tags)
		}
		return tag
	}
	has(cfg,
		udp(of("all true held true not false of 1 free"), `{"process_path_regex":`+free+`}`)+`{"outbound":"direct","process_path_regex":`+free+`},`+
			udp(of("all false held true not false of 1 half"), `{"ip_cidr":["192.0.2.0/24"],"process_path_regex":`+half+`}`),
		udp("direct-udp", `{"ip_is_private":true},{"process_path_regex":["(?i)^C:[/\\\\]e[/\\\\]xray\\.exe$"]}`)+
			udp(of("all false held true not false of 1 game"), `{"ip_is_private":true},{"process_path_regex":`+game+`}`)+
			udp(of("all true held true not false of 1 free"), `{"ip_is_private":true},{"process_path_regex":`+free+`}`)+
			udp(of("all false held false not true of 2 game"), `{"ip_is_private":true}`)+`{"ip_is_private":true,"outbound":"direct"}`)
	if len(tags) != 4 {
		t.Errorf("the owners are %v", tags)
	}
	again := s.HybridTUN([]*link.Node{mustNode(t, rawVless)}, "vair-1", 10001)
	if e26ToJSON(again) != e26ToJSON(cfg) || len(s.DirectUDP.Owners()) != 4 {
		t.Error("built once more, the configuration is another one")
	}
}

func TestLogLinesOfTheRelay(t *testing.T) {
	for _, c := range []struct {
		engine, line, want string
		told               bool
	}{
		{"singbox", "router: match[7] network=udp && domain_suffix=[a.example b.example] && !(process_path_regex=[x y]) => route(direct-udp)", "router: match[7] domain_suffix=[a.example b.example] => route(direct)", true},
		{"singbox", "router: match[7] network=udp && ip_cidr=192.0.2.0/24 => route(direct-udp)", "router: match[7] ip_cidr=192.0.2.0/24 => route(direct)", true},
		{"singbox", "router: match[7] network=udp && ip_cidr=192.0.2.0/24 && process_path_regex=x => route(direct-udp-12)", "router: match[7] ip_cidr=192.0.2.0/24 => route(direct)", true},
		{"singbox", "router: match[7] network=udp && process_path_regex=x => route(direct-udp-1)", "router: match[7] process_path_regex=x => route(direct)", true},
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
