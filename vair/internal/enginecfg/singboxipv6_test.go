package enginecfg

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"vair/internal/link"
)

const v6Refusal = `{"action":"reject","mode":"and","rules":[{"ip_version":6},{"invert":true,"ip_is_private":true}],"type":"logical"}`

// everyTunnel is a tunnel of either engine in every routing mode, with something
// sent out directly in each of the ways there are: the local network, a program,
// a site and an address of the lists, the JSON rules, the bypass, a country.
func everyTunnel(t *testing.T, ipv6 string, each func(name, server string, s *Session, cfg map[string]interface{})) {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"geosite-ru.srs", "geoip-ru.srs", "geosite-ru-blocked.srs", "geoip-ru-blocked.srs"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	orders := [][]string{nil, {"direct", "proxy", "block"}, {"proxy", "direct", "block"}}
	everySession(func(name string, s *Session) {
		for _, order := range orders {
			for _, on := range []bool{true, false} {
				s.IPv6, s.TunnelIPv6, s.HostIPv6 = ipv6, ipv6 != IPv6Direct, true
				s.RuleSetDir, s.Order, s.AllowLAN, s.LeakProtection, s.FakeIP = dir, order, on, on, on
				s.DirectApps = []string{"bank.exe"}
				s.Direct = []string{"direct.example", "2001:db8:d::/48"}
				s.Proxy = []string{"vpn.example", "2001:db8:e::/48"}
				s.Block = []string{"blocked.example"}
				s.JSONRules = []JSONRule{
					{Outbound: "direct", Domains: []string{"domain:direct.example"}},
					{Outbound: "direct", IPs: []string{"2001:db8:d::/48"}},
				}
				s.MTU, s.Stack = 1500, "gvisor"
				full := fmt.Sprintf("%s, order %v, LAN and DNS protection %v", name, order, on)
				each(full+", hybrid", `["1.2.3.4/32"]`, s, s.HybridTUN([]*link.Node{mustNode(t, rawVless)}, "vair-1", 10001))
				each(full+", sing-box", `["5.6.7.8/32"]`, s, s.SingboxTUN([]*link.Node{mustNode(t, rawHy2)}, "vair-1"))
			}
		}
	})
}

func directOut(t *testing.T, cfg map[string]interface{}) map[string]interface{} {
	t.Helper()
	for _, raw := range cfg["outbounds"].([]interface{}) {
		if out := raw.(map[string]interface{}); out["tag"] == "direct" {
			return out
		}
	}
	t.Fatal("no direct outbound")
	return nil
}

// Blocked means that no IPv6 leaves the computer: the refusal comes before every
// rule that sends something out directly, whatever put that rule there. It was
// the last one, and a bypassed country, a program without VPN and a site of the
// "without VPN" list went out over IPv6 with the machine's own address. Ahead of
// it are only the server and the engines, which may have no other address to use.
func TestBlockedIPv6IsRefusedBeforeAnythingGoesDirect(t *testing.T) {
	everyTunnel(t, IPv6Blocked, func(name, server string, s *Session, cfg map[string]interface{}) {
		refused, local, direct := -1, -1, 0
		for i, r := range routeRules(cfg) {
			switch {
			case e26ToJSON(r) == v6Refusal:
				if refused >= 0 {
					t.Errorf("%s: refused twice", name)
				}
				refused = i
				if next := e26ToJSON(routeRules(cfg)[i+1]); next != `{"action":"route-options","ip_version":6,"udp_connect":true}` {
					t.Errorf("%s: a local UDP session may go on to the internet: %s", name, next)
				}
			case r["outbound"] == "direct" && refused < 0:
				if e26ToJSON(r["ip_cidr"]) != server && e26ToJSON(r) != e26ToJSON(s.engineCarveOut()) {
					t.Errorf("%s: goes out directly before IPv6 is refused: %s", name, e26ToJSON(r))
				}
			case r["outbound"] == "direct":
				direct++
				if r["ip_is_private"] == true {
					local = i
				}
			}
		}
		if refused < 0 {
			t.Fatalf("%s: IPv6 is not refused: %s", name, e26ToJSON(routeRules(cfg)))
		}
		if direct == 0 {
			t.Errorf("%s: nothing goes directly, the test tests nothing", name)
		}
		// The local network keeps working over IPv6 while it is allowed.
		if s.AllowLAN != (local > refused) {
			t.Errorf("%s: the local network's rule is at %d, the refusal at %d", name, local, refused)
		}
	})
}

// A connection to a placeholder is one to a name, which the refusal does not
// see: the direct outbound looks it up, and must not find an IPv6 address. The
// default resolver, which answers for the servers, still may.
func TestBlockedIPv6IsNotLookedUpForWhatGoesDirect(t *testing.T) {
	everyTunnel(t, IPv6Blocked, func(name, _ string, s *Session, cfg map[string]interface{}) {
		server := map[bool]string{true: "dns-direct", false: "dns-local"}[s.LeakProtection]
		if got, want := e26ToJSON(directOut(t, cfg)["domain_resolver"]), `{"server":"`+server+`","strategy":"ipv4_only"}`; got != want {
			t.Errorf("%s: names that go directly are looked up by %s, want %s", name, got, want)
		}
		if got, want := e26ToJSON(cfg["route"].(map[string]interface{})["default_domain_resolver"]), `{"server":"`+server+`","strategy":"prefer_ipv4"}`; got != want {
			t.Errorf("%s: the servers' names are looked up by %s, want %s", name, got, want)
		}
	})
}

// The other two choices refuse nothing and look names up as before.
func TestIPv6ThatIsNotBlockedGoesDirect(t *testing.T) {
	for _, ipv6 := range []string{IPv6Tunnel, IPv6Direct} {
		everyTunnel(t, ipv6, func(name, _ string, _ *Session, cfg map[string]interface{}) {
			for _, r := range routeRules(cfg) {
				if e26ToJSON(r) == v6Refusal || r["ip_version"] != nil {
					t.Errorf("%s, %s: IPv6 is refused: %s", ipv6, name, e26ToJSON(r))
				}
			}
			if r := directOut(t, cfg)["domain_resolver"]; r != nil {
				t.Errorf("%s, %s: names that go directly are looked up by %v", ipv6, name, r)
			}
		})
	}
}

// On a machine without IPv6 of its own the refusal is for what the mode would
// have sent out directly for want of a rule, so there it stays the last one.
func TestIPv6TheMachineDoesNotHaveIsRefusedLast(t *testing.T) {
	everyTunnel(t, IPv6Tunnel, func(name, _ string, s *Session, _ map[string]interface{}) {
		s.HostIPv6 = false
		rules := s.singboxRules(true)
		last := e26ToJSON(rules[len(rules)-1])
		if direct := s.Mode != "proxy_all" && s.Mode != "bypass_countries"; direct != (last == `{"action":"reject","ip_version":6}`) {
			t.Errorf("%s: the last rule is %s", name, last)
		}
		for _, r := range rules {
			if e26ToJSON(r) == v6Refusal {
				t.Errorf("%s: IPv6 is refused as if it were blocked", name)
			}
		}
	})
}
