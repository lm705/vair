package enginecfg

import (
	"slices"
	"strings"
	"testing"

	"vair/internal/link"
)

func TestRuleOrderIsValidated(t *testing.T) {
	for _, in := range [][]string{nil, {"block"}, {"block", "block", "proxy"}, {"block", "direct", "nope"}, {"block", "direct", "proxy", "x"}} {
		if got := validRuleOrder(in); strings.Join(got, ",") != "block,direct,proxy" {
			t.Errorf("%v read as %v, want the default", in, got)
		}
	}
	if got := validRuleOrder([]string{" Proxy", "BLOCK", "direct"}); strings.Join(got, ",") != "proxy,block,direct" {
		t.Errorf("got %v", got)
	}
}

// A name is asked of the server that goes with the way its site is sent, on
// whichever lists it is and in whatever order they are checked: the bypass's
// sites of «DNS for these sites», the others that go directly of Direct DNS, and
// one that goes through the VPN of neither.
func TestNamesAreLookedUpTheWayTheirSitesGo(t *testing.T) {
	sites := []string{
		"direct-bypass.example", "direct-fallen.example", "direct-proxy.example",
		"proxy-bypass.example", "proxy-fallen.example", "direct-proxy-bypass.example",
		"direct-proxy-fallen.example", "bypass.example", "fallen.example", "direct.example", "proxy.example",
	}
	on := func(list string) (out []string) {
		for _, d := range sites {
			if strings.Contains(d, list) {
				out = append(out, d)
			}
		}
		return out
	}
	first := func(rules []interface{}, site, key string) string {
		for _, r := range rules {
			m, _ := r.(map[string]interface{})
			if ds, _ := m["domain_suffix"].([]string); slices.Contains(ds, site) && m[key] != nil {
				return m[key].(string)
			}
		}
		return ""
	}
	for _, order := range []string{"block direct proxy", "block proxy direct", "direct block proxy", "direct proxy block", "proxy block direct", "proxy direct block", "json"} {
		for _, mode := range []string{"proxy_all", "only_selected", "bypass_countries"} {
			s := &Session{Mode: mode, Order: strings.Fields(order), JSON: order == "json",
				Direct: on("direct"), Proxy: on("proxy"), BypassSites: on("bypass"), FallenSites: on("fallen"),
				LeakProtection: true, DirectDNS: "77.88.8.8", MTU: 1500, Stack: "gvisor"}
			if s.JSON {
				entries := func(sites []string) (out []string) {
					for _, d := range sites {
						out = append(out, "domain:"+d)
					}
					return out
				}
				s.JSONRules = []JSONRule{{Outbound: "proxy", Domains: entries(s.Proxy)}, {Outbound: "direct", Domains: entries(s.Direct)}}
			}
			cfg := s.SingboxTUN([]*link.Node{mustNode(t, rawHy2)}, "vair-1")
			dns := cfg["dns"].(map[string]interface{})
			for _, site := range sites {
				way := first(cfg["route"].(map[string]interface{})["rules"].([]interface{}), site, "outbound")
				if way == "" {
					t.Fatalf("%s, %s: %s has no rule", order, mode, site)
				}
				server := first(dns["rules"].([]interface{}), site, "server")
				around := server == "dns-direct" || server == "dns-dpi"
				if around != (way == "direct") {
					t.Errorf("%s, %s: %s goes %s, its name is asked of %q", order, mode, site, way, server)
				}
				if strings.HasSuffix(site, "-bypass.example") && strings.HasPrefix(order, "block") && server != "dns-dpi" {
					t.Errorf("%s, %s: the bypass's %s is asked of %q", order, mode, site, server)
				}
			}
		}
	}
}
