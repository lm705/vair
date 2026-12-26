package enginecfg

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"

	"vair/internal/link"
)

const xrayV6Refusal = `{"ip":["2000::/3","64:ff9b::/96"],"outboundTag":"block","type":"field"}`

func xrayRoutingRules(cfg map[string]interface{}) []interface{} {
	return cfg["routing"].(map[string]interface{})["rules"].([]interface{})
}

// In proxy mode the direct traffic is xray's own to send. Blocked, the routing
// refuses an IPv6 address before any rule that would send it out directly, and
// the direct outbound opens nothing over IPv6 besides the local network: a name
// with no IPv4 address used to be handed to the system and go out over IPv6.
func TestBlockedIPv6InXray(t *testing.T) {
	everySession(func(name string, s *Session) {
		s.Direct = []string{"direct.example", "2001:db8:d::/48"}
		s.JSONRules = []JSONRule{{Outbound: "direct", IPs: []string{"2001:db8:d::/48"}}}
		for _, ipv6 := range []string{IPv6Blocked, IPv6Tunnel, IPv6Direct} {
			s.IPv6 = ipv6
			cfg := s.Xray([]*link.Node{mustNode(t, rawVless)}, 10808, 10809)
			refused, direct := -1, -1
			for i, r := range xrayRoutingRules(cfg) {
				switch {
				case e26ToJSON(r) == xrayV6Refusal:
					refused = i
				case direct < 0 && r.(map[string]interface{})["outboundTag"] == "direct":
					direct = i
				}
			}
			out := directOut(t, cfg)
			strategy := out["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})["domainStrategy"]
			got := e26ToJSON(out["settings"])
			if ipv6 != IPv6Blocked {
				if refused >= 0 || strategy != "UseIP" || got != "{}" {
					t.Errorf("%s, %s: IPv6 is refused: rule %d, %v, %s", name, ipv6, refused, strategy, got)
				}
				continue
			}
			if refused < 0 || direct < refused {
				t.Errorf("%s: the refusal is at %d, the first direct rule at %d", name, refused, direct)
			}
			want := `{"firewall":[{"action":"allow","ip":["::1/128","fc00::/7","fe80::/10","ff00::/8"]},{"action":"block","delay":0,"ip":["::/0"]}]}`
			if strategy != "ForceIPv4" || got != want {
				t.Errorf("%s: the direct outbound has %v and %s", name, strategy, got)
			}
		}
	})
}

// A DNS server asked past the tunnel is traffic of this computer too: one at an
// IPv6 address is not asked while IPv6 is blocked. The interface says so under
// the field (refusedIPv6 in frontend/src/dns.ts), and its test reads this table.
func TestBlockedIPv6DNSServers(t *testing.T) {
	raw, err := os.ReadFile("testdata/dnsipv6.json")
	if err != nil {
		t.Fatal(err)
	}
	var table map[string]bool
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for v, refused := range table {
		own, ok := ParseDNSServer(v)
		if !ok {
			t.Fatalf("%q is not a server", v)
		}
		if got := DirectDNS(v, IPv6Blocked); (got == DNSServer{Type: "udp", Host: DefaultDirectDNS}) != refused {
			t.Errorf("direct %q: asked at %+v", v, got)
		}
		if got := PlainDNSAddress("bootstrap", v, "9.9.9.9", IPv6Blocked); (got == "9.9.9.9") != refused {
			t.Errorf("bootstrap %q: asked at %s", v, got)
		}
		if got := DirectDNS(v, IPv6Tunnel); !reflect.DeepEqual(got, own) {
			t.Errorf("direct %q with IPv6 allowed: asked at %+v", v, got)
		}
		if _, _, _, ok := BypassDoH(v, IPv6Tunnel); ok {
			addr, _, _, ok := BypassDoH(v, IPv6Blocked)
			if want, _, _, _ := BypassDoH(v, IPv6Tunnel); !ok || (want != bypassDoHPresets[""]) && (addr == bypassDoHPresets[""]) != refused {
				t.Errorf("bypass %q: asked at %s", v, addr)
			}
		}
	}
	system := []string{"2001:db8::53", "192.0.2.53", "fd00::53"}
	s := &Session{SystemDNS: system}
	s.IPv6 = IPv6Blocked
	if got := s.systemDNS(); !slices.Equal(got, system[1:]) {
		t.Errorf("the system's resolvers: %v", got)
	}
	s.IPv6 = IPv6Direct
	if got := s.systemDNS(); !slices.Equal(got, system) {
		t.Errorf("the system's resolvers with IPv6 allowed: %v", got)
	}
}
