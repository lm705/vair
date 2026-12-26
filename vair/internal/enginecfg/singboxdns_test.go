package enginecfg

import (
	"strings"
	"testing"
)

// A DNS rule may only name a rule-set the route attaches. The two are decided
// by different things — the rule by a setting, the sets by the routing mode —
// and when they disagreed the engine refused to start at all:
//
//	FATAL start service: initialize DNS rule[0]: rule-set not found: geosite-ru
func TestADNSRuleNeverNamesAnUnattachedRuleSet(t *testing.T) {
	// The mode attaches nothing; the DNS block asks for geosite-ru anyway.
	route := map[string]interface{}{}
	dns := map[string]interface{}{"rules": []interface{}{
		map[string]interface{}{"rule_set": "geosite-ru", "server": "dns-direct"},
		map[string]interface{}{"domain_suffix": []string{"example.com"}, "server": "dns-direct"},
	}}
	new(Session).reconcileDNSRuleSets(route, dns)

	rules, _ := dns["rules"].([]interface{})
	sets, _ := route["rule_set"].([]interface{})
	named := map[string]bool{}
	for _, raw := range sets {
		if m, ok := raw.(map[string]interface{}); ok {
			named[m["tag"].(string)] = true
		}
	}
	for _, raw := range rules {
		m, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		if tag, _ := m["rule_set"].(string); tag != "" && !named[tag] {
			t.Errorf("DNS rule names %q, which nothing attaches", tag)
		}
	}
	// Whatever happened to the rule-set rule, the plain one is untouched.
	if len(rules) == 0 {
		t.Fatal("every DNS rule was dropped")
	}

	// A set the route already attaches is left exactly as it was.
	route = map[string]interface{}{"rule_set": []interface{}{
		map[string]interface{}{"type": "local", "tag": "geosite-ru-blocked", "format": "binary", "path": "x.srs"},
	}}
	dns = map[string]interface{}{"rules": []interface{}{
		map[string]interface{}{"rule_set": "geosite-ru-blocked", "server": "dns-remote"},
	}}
	new(Session).reconcileDNSRuleSets(route, dns)
	if got, _ := route["rule_set"].([]interface{}); len(got) != 1 {
		t.Errorf("attached sets = %d, want the one that was already there", len(got))
	}
	if got, _ := dns["rules"].([]interface{}); len(got) != 1 {
		t.Errorf("DNS rules = %d, want the one that was already valid", len(got))
	}
}

// Where the bypass sites' names are asked, for every kind of choice: Quad9 by
// default, the presets by address, Direct DNS as no DoH at all, and an own
// address or URL — one with a name instead of an address falls back.
func TestDPIDoHEndpoint(t *testing.T) {
	cases := []struct {
		v, addr string
		port    int
		path    string
		ok      bool
		xray    string
	}{
		{"", "9.9.9.9", 0, "/dns-query", true, "https+local://9.9.9.9/dns-query"},
		{"cloudflare", "1.1.1.1", 0, "/dns-query", true, "https+local://1.1.1.1/dns-query"},
		{"google", "8.8.8.8", 0, "/dns-query", true, "https+local://8.8.8.8/dns-query"},
		{"adguard", "94.140.14.14", 0, "/dns-query", true, "https+local://94.140.14.14/dns-query"},
		{"direct", "", 0, "", false, ""},
		{" 149.112.112.112 ", "149.112.112.112", 0, "/dns-query", true, "https+local://149.112.112.112/dns-query"},
		{"[2620:fe::fe]", "2620:fe::fe", 0, "/dns-query", true, "https+local://[2620:fe::fe]/dns-query"},
		{"https://45.90.28.0:8443/abc123", "45.90.28.0", 8443, "/abc123", true, "https+local://45.90.28.0:8443/abc123"},
		{"https://dns.example.org/dns-query", "9.9.9.9", 0, "/dns-query", true, "https+local://9.9.9.9/dns-query"},
	}
	for _, c := range cases {
		v := strings.TrimSpace(c.v) // as the settings give it
		addr, port, path, ok := BypassDoH(v, IPv6Tunnel)
		if addr != c.addr || port != c.port || path != c.path || ok != c.ok {
			t.Errorf("%q: %s %d %s %v, want %s %d %s %v", c.v, addr, port, path, ok, c.addr, c.port, c.path, c.ok)
		}
		if got := bypassDoHURL(v, IPv6Tunnel); got != c.xray {
			t.Errorf("%q: xray %q, want %q", c.v, got, c.xray)
		}
		s := (&Session{BypassDNS: v}).bypassDNSServer()
		if !c.ok {
			if s != nil {
				t.Errorf("%q: a DoH server for Direct DNS", c.v)
			}
			continue
		}
		if s["server"] != c.addr || (c.port != 0 && s["server_port"] != c.port) || (c.path != "/dns-query" && s["path"] != c.path) {
			t.Errorf("%q: sing-box server %v", c.v, s)
		}
	}
}

// While IPv6 is blocked, a resolver of the system out on the internet at an IPv6
// address is not left for sing-box to find: it asks it, whatever filters there
// are around it.
func TestTheSystemsIPv6ResolverIsNotLeftToSingBox(t *testing.T) {
	const v4, v6, router = "192.0.2.53", "2001:db8::53", "fd00::53"
	for _, c := range []struct {
		name, ipv6 string
		system     []string
		want       string // the resolver named; "" for "local"
		direct     string // what "Direct DNS: system" asks, when it is another
	}{
		{name: "one of each", ipv6: IPv6Blocked, system: []string{v4, v6}, want: v4},
		{name: "the router's at an IPv6 address", ipv6: IPv6Blocked, system: []string{"fe80::1%7", router, v6}, want: router},
		{name: "none on the internet over IPv6", ipv6: IPv6Blocked, system: []string{v4, router}},
		{name: "no other", ipv6: IPv6Blocked, system: []string{v6}, direct: DefaultDirectDNS},
		{name: "not known", ipv6: IPv6Blocked},
		{name: "IPv6 in the tunnel", ipv6: IPv6Tunnel, system: []string{v4, v6}},
		{name: "IPv6 direct", ipv6: IPv6Direct, system: []string{v4, v6}},
	} {
		server := func(tag, addr string) string {
			if addr == "" {
				return `{"tag":"` + tag + `","type":"local"}`
			}
			return `{"server":"` + addr + `","tag":"` + tag + `","type":"udp"}`
		}
		everySession(func(mode string, s *Session) {
			for _, protect := range []bool{true, false} {
				s.IPv6, s.SystemDNS, s.DirectDNS, s.LeakProtection = c.ipv6, c.system, DirectDNSSystem, protect
				dns := s.singboxDNS(protect, false)
				got := e26ToJSON(dns["servers"])
				direct := c.want
				if c.direct != "" {
					direct = c.direct
				}
				for _, want := range []string{server("dns-local", c.want), server("dns-direct", direct)} {
					if !strings.Contains(got, want) {
						t.Errorf("%s, %s: no %s in %s", c.name, mode, want, got)
					}
				}
				// The devices that answer for themselves still do.
				rules := e26ToJSON(dns["rules"])
				mdns := strings.Index(rules, `{"domain_suffix":["local"],"server":"dns-mdns"}`)
				if named := c.want != ""; named != (mdns >= 0) || named != strings.Contains(got, server("dns-mdns", "")) || mdns > strings.Index(rules, `"server":"dns-local"`) {
					t.Errorf("%s, %s: the .local names: %s, %s", c.name, mode, rules, got)
				}
			}
		})
	}
}
