package core

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"vair/internal/link"

	"vair/internal/enginecfg"
)

func withIPv6Mode(t *testing.T, mode string) {
	t.Helper()
	withHostIPv6Off(t, false) // the machine running the tests must not decide them
	settingsMu.Lock()
	prev := appSettings.IPv6Mode
	appSettings.IPv6Mode = mode
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.IPv6Mode = prev
		settingsMu.Unlock()
	})
}

func withHostIPv6Off(t *testing.T, off bool) {
	t.Helper()
	prev := hostIPv6Off
	hostIPv6Off = func() bool { return off }
	t.Cleanup(func() { hostIPv6Off = prev })
}

// A system with IPv6 turned off refuses the tunnel an IPv6 address (Windows:
// "set ipv6 address: Element not found") and the tunnel never starts. There,
// and only there, the tunnel takes IPv4 alone, whatever the IPv6 choice; with
// IPv6 on, blocked and tunnel keep their address.
func TestTunnelTakesNoIPv6WhenTheSystemHasNone(t *testing.T) {
	hy2, err := link.ParseNode("hysteria2://pw@203.0.113.139:443?sni=a.example#hy2")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{enginecfg.IPv6Blocked, enginecfg.IPv6Tunnel, enginecfg.IPv6Direct} {
		withIPv6Mode(t, mode)
		withHostIPv6Off(t, true)
		for name, cfg := range map[string]map[string]interface{}{
			"hybrid": buildHybridTUNConfig("vair-test", "203.0.113.139", 10818),
			"pure":   buildSingboxTUNConfig(hy2, "vair-test"),
		} {
			addrs, _ := tunAddresses(t, cfg)
			if hasV6(addrs) || len(addrs) != 1 || addrs[0] != "172.19.0.1/30" {
				t.Errorf("%s, %s, IPv6 off: tunnel addresses %v, want only the IPv4 one", mode, name, addrs)
			}
		}
		withHostIPv6Off(t, false)
		addrs, _ := tunAddresses(t, buildHybridTUNConfig("vair-test", "203.0.113.139", 10818))
		if hasV6(addrs) != (mode != enginecfg.IPv6Direct) {
			t.Errorf("%s, IPv6 on: tunnel addresses %v", mode, addrs)
		}
	}
}

// tunAddresses returns the addresses the TUN inbound of a generated config asks
// for, and the route rules alongside them.
func tunAddresses(t *testing.T, cfg map[string]interface{}) ([]string, []interface{}) {
	t.Helper()
	inbounds, _ := cfg["inbounds"].([]interface{})
	if len(inbounds) == 0 {
		t.Fatal("no inbounds in the generated config")
	}
	tun, _ := inbounds[0].(map[string]interface{})
	addrs, _ := tun["address"].([]string)
	route, _ := cfg["route"].(map[string]interface{})
	rules, _ := route["rules"].([]interface{})
	return addrs, rules
}

func hasV6(addrs []string) bool {
	for _, a := range addrs {
		if strings.Contains(a, ":") {
			return true
		}
	}
	return false
}

// hasV6Reject finds a refusal of IPv6, of all of it or of the public addresses
// (a logical rule).
func hasV6Reject(rules []interface{}) bool {
	for _, r := range rules {
		m, _ := r.(map[string]interface{})
		if m["action"] != "reject" {
			continue
		}
		parts, _ := m["rules"].([]interface{})
		for _, p := range append([]interface{}{m}, parts...) {
			if c, _ := p.(map[string]interface{}); c["ip_version"] == 6 {
				return true
			}
		}
	}
	return false
}

// Blocking IPv6 means holding the route and refusing it, not leaving it to the
// physical interface: an address on the interface is what makes auto_route
// claim ::/0, and without that claim there is nothing to refuse — the traffic
// simply leaves with the machine's own address on it.
func TestBlockedIPv6HoldsTheRouteAndRefuses(t *testing.T) {
	withIPv6Mode(t, enginecfg.IPv6Blocked)
	addrs, rules := tunAddresses(t, buildHybridTUNConfig("vair-test", "203.0.113.139", 10818))
	if !hasV6(addrs) {
		t.Errorf("no v6 address on the tunnel, so ::/0 is not ours: %v", addrs)
	}
	if !hasV6Reject(rules) {
		t.Error("v6 is routed into the tunnel and then not refused — that is a black hole, not a block")
	}
}

func TestTunnelledIPv6IsCarriedNotRefused(t *testing.T) {
	withIPv6Mode(t, enginecfg.IPv6Tunnel)
	addrs, rules := tunAddresses(t, buildHybridTUNConfig("vair-test", "203.0.113.139", 10818))
	if !hasV6(addrs) {
		t.Errorf("v6 cannot go through a tunnel with no v6 address: %v", addrs)
	}
	if hasV6Reject(rules) {
		t.Error("v6 is carried in this mode, so nothing should refuse it")
	}
	if got := buildDNSBlock(true, false)["strategy"]; got != "prefer_ipv4" {
		t.Errorf("dns strategy = %q, want AAAA allowed but A preferred", got)
	}
}

// The third choice is the behaviour the program had before the setting existed,
// and it is the only one where v6 leaves outside the tunnel. It has to be
// exactly that and nothing else — no half-claimed route.
func TestDirectIPv6LeavesTheTunnelAlone(t *testing.T) {
	withIPv6Mode(t, enginecfg.IPv6Direct)
	addrs, rules := tunAddresses(t, buildHybridTUNConfig("vair-test", "203.0.113.139", 10818))
	if hasV6(addrs) {
		t.Errorf("the tunnel claimed v6 in the one mode that must not: %v", addrs)
	}
	if hasV6Reject(rules) {
		t.Error("nothing should be refused in this mode")
	}
}

// The server's own address must resolve whatever the user chose for their
// traffic: ipv4_only applied to it would make a VPN server with only an AAAA
// record unreachable, and the tunnel could not be built at all.
func TestServerAddressResolvesEvenWhenIPv6IsBlocked(t *testing.T) {
	withIPv6Mode(t, enginecfg.IPv6Blocked)
	cfg := buildHybridTUNConfig("vair-test", "203.0.113.139", 10818)
	route, _ := cfg["route"].(map[string]interface{})
	res, ok := route["default_domain_resolver"].(map[string]interface{})
	if !ok {
		t.Fatalf("default_domain_resolver = %#v, want an object carrying its own strategy", route["default_domain_resolver"])
	}
	if res["strategy"] != "prefer_ipv4" {
		t.Errorf("strategy = %v, want prefer_ipv4 so an AAAA-only server still resolves", res["strategy"])
	}
}

// The engine is the authority on its own schema. These configurations are what
// the program will hand it, so they are checked by the binary that has to read
// them — a field name invented from memory fails here rather than on a user's
// machine.
func TestSingboxAcceptsEveryIPv6Mode(t *testing.T) {
	sb := singboxPathForTest()
	if sb == "" {
		t.Skip("sing-box binary not next to the tests")
	}
	hy2, err := link.ParseNode("hysteria2://letmein@example.org:443?sni=example.org#udp")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, mode := range []string{enginecfg.IPv6Blocked, enginecfg.IPv6Tunnel, enginecfg.IPv6Direct} {
		for _, fake := range []bool{false, true} {
			name := mode
			if fake {
				name += "+fakeip"
			}
			t.Run(name, func(t *testing.T) {
				withIPv6Mode(t, mode)
				settingsMu.Lock()
				prevFake, prevLeak := appSettings.FakeIPDisabled, appSettings.DNSLeakProtection
				appSettings.FakeIPDisabled, appSettings.DNSLeakProtection = !fake, true
				settingsMu.Unlock()
				defer func() {
					settingsMu.Lock()
					appSettings.FakeIPDisabled, appSettings.DNSLeakProtection = prevFake, prevLeak
					settingsMu.Unlock()
				}()
				for label, cfg := range map[string]map[string]interface{}{
					"hybrid": buildHybridTUNConfig("vair-test", "203.0.113.139", 10818),
					"pure":   buildSingboxTUNConfig(hy2, "vair-test"),
				} {
					raw, err := json.MarshalIndent(cfg, "", " ")
					if err != nil {
						t.Fatalf("%s marshal: %v", label, err)
					}
					path := filepath.Join(t.TempDir(), label+".json")
					if err := os.WriteFile(path, raw, 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					out, err := exec.Command(sb, "check", "-c", path).CombinedOutput()
					if err != nil {
						t.Errorf("sing-box refuses the %s config: %v\n%s", label, err, out)
					}
				}
			})
		}
	}
}

// singboxPathForTest finds the engine beside the built app, if it is there.
func singboxPathForTest() string {
	for _, p := range []string{
		filepath.Join("..", "bin", "sing-box.exe"),
		filepath.Join("..", "bin", "sing-box"),
	} {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	return ""
}

// What the service keeps in besides the tunnel's own traffic, by the settings.
func TestWhatTheTunnelKeepsInOfIPv6(t *testing.T) {
	for _, c := range []struct {
		mode      string
		protect   bool
		ipv6, dns bool
	}{
		{enginecfg.IPv6Blocked, true, true, false},
		{enginecfg.IPv6Blocked, false, true, false},
		{enginecfg.IPv6Tunnel, true, false, false},
		{enginecfg.IPv6Direct, true, false, true},
		{enginecfg.IPv6Direct, false, false, false},
	} {
		withIPv6Mode(t, c.mode)
		settingsMu.Lock()
		before := appSettings.DNSLeakProtection
		appSettings.DNSLeakProtection = c.protect
		settingsMu.Unlock()
		b := tunnelBlocks(true)
		settingsMu.Lock()
		appSettings.DNSLeakProtection = before
		settingsMu.Unlock()
		if b.IPv6 != c.ipv6 || b.IPv6DNS != c.dns || !b.KillSwitch {
			t.Errorf("%s, leak protection %v: %+v", c.mode, c.protect, b)
		}
	}
}
