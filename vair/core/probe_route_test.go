package core

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
)

func TestAutoProbeHost(t *testing.T) {
	prev := autoProbeURL
	t.Cleanup(func() { autoProbeURL = prev })
	for url, want := range map[string]string{
		"https://www.gstatic.com/generate_204": "www.gstatic.com",
		"https://Probe.Example:8443/x?y=1":     "probe.example",
		"http://127.0.0.1:41234/204":           "",
		"http://[::1]:41234/204":               "",
	} {
		autoProbeURL = url
		if got := autoProbeHost(); got != want {
			t.Errorf("autoProbeHost(%q) = %q, want %q", url, got, want)
		}
	}
	autoProbeURL = "http://127.0.0.1:41234/204"
	if probeRouteRule() != nil || probeXrayRule() != nil || probeDNSRule("dns-remote") != nil {
		t.Error("a rule for a loopback address, which never leaves the machine")
	}
}

func withCheckSetting(t *testing.T, v string) {
	t.Helper()
	settingsMu.Lock()
	saved := appSettings
	appSettings.TunnelCheckURL = v
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
}

// The address chosen in Settings → Connection is the one checked and the one
// taken through the tunnel; a blank or broken value is the built-in one.
func TestTheChosenCheckAddressIsCheckedAndRouted(t *testing.T) {
	withCheckSetting(t, "https://cp.cloudflare.com/generate_204")
	if got := tunnelCheckURL(); got != "https://cp.cloudflare.com/generate_204" {
		t.Fatalf("tunnelCheckURL = %q", got)
	}
	if r := probeRouteRule(); r == nil || !ruleHas(r, "domain", "cp.cloudflare.com") {
		t.Errorf("sing-box rule = %v", r)
	}
	if r := probeXrayRule(); r == nil || !ruleHas(r, "domain", "full:cp.cloudflare.com") {
		t.Errorf("xray rule = %v", r)
	}
	if r := probeDNSRule("dns-remote"); r == nil || !ruleHas(r, "domain", "cp.cloudflare.com") {
		t.Errorf("DNS rule = %v", r)
	}

	// An address: routed by address, and no name to look up.
	withCheckSetting(t, "http://1.1.1.1/cdn-cgi/trace")
	if r := probeRouteRule(); r == nil || !ruleHas(r, "ip_cidr", "1.1.1.1/32") || r["outbound"] != "proxy" {
		t.Errorf("sing-box rule for an address = %v", r)
	}
	if r := probeXrayRule(); r == nil || !ruleHas(r, "ip", "1.1.1.1") || r["outboundTag"] != "proxy" {
		t.Errorf("xray rule for an address = %v", r)
	}
	if r := probeDNSRule("dns-remote"); r != nil {
		t.Errorf("a DNS rule for an address: %v", r)
	}
	withCheckSetting(t, "https://[2606:4700:4700::1111]/")
	if r := probeRouteRule(); r == nil || !ruleHas(r, "ip_cidr", "2606:4700:4700::1111/128") {
		t.Errorf("sing-box rule for a v6 address = %v", r)
	}

	for _, v := range []string{"", "  ", "ftp://example.org/", "no scheme"} {
		withCheckSetting(t, v)
		if got := tunnelCheckURL(); got != autoProbeURL {
			t.Errorf("setting %q: tunnelCheckURL = %q, want the built-in %q", v, got, autoProbeURL)
		}
	}
}

// A save cannot store an address the check could not request: the one before
// stays.
func TestTheCheckAddressIsSanitised(t *testing.T) {
	cur := AppSettings{TunnelCheckURL: "https://cp.cloudflare.com/generate_204"}
	s := cur
	s.TunnelCheckURL = "cp.cloudflare.com"
	sanitizeTestURLs(&s, cur)
	if s.TunnelCheckURL != cur.TunnelCheckURL {
		t.Errorf("an address without a scheme was stored: %q", s.TunnelCheckURL)
	}
	s.TunnelCheckURL = " "
	sanitizeTestURLs(&s, cur)
	if s.TunnelCheckURL != "" {
		t.Errorf("clearing the field kept %q", s.TunnelCheckURL)
	}
}

// A running connection is checked with the address it was started with — its
// routes take that one through the tunnel — and a changed setting waits for the
// next connection; the session panel shows the change pending.
func TestARunningConnectionKeepsItsCheckAddress(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.Host)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fake.Close()
	_, portStr, _ := net.SplitHostPort(fake.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	withCheckSetting(t, "http://started.invalid/204")
	cm, _, _ := proxySession(t, port, "alive")
	cm.startedWith = captureSessionFacts("xray")
	if cm.startedWith.CheckURL != "http://started.invalid/204" {
		t.Fatalf("session facts CheckURL = %q", cm.startedWith.CheckURL)
	}
	withCheckSetting(t, "http://changed.invalid/204")
	if ok, _ := probeLiveTunnel(cm); !ok {
		t.Fatal("the probe failed against a server that answers")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, h := range asked {
		if h != "started.invalid" {
			t.Errorf("the probe asked %q, want the address the connection started with", h)
		}
	}
	if len(asked) == 0 {
		t.Error("the probe asked nothing")
	}
}

// withProbeLists puts the tunnel check's name where a user could — on the
// without-VPN list, and gstatic.com on the block list — with the DPI bypass
// running on the YouTube list, which has it, and the lists in the given order.
func withProbeLists(t *testing.T, mode string, order []string) {
	t.Helper()
	settingsMu.Lock()
	saved := appSettings
	appSettings.RoutingMode = mode
	appSettings.RuleOrder = order
	appSettings.DirectDomains = []string{"gstatic.com"}
	appSettings.BlockDomains = []string{"blocked.example", "gstatic.com"}
	appSettings.IPv6Mode = "blocked"
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
	withDPIRunning(t, []string{"youtube.com", "www.gstatic.com"})
}

func ruleHas(m map[string]interface{}, key, value string) bool {
	vs, _ := m[key].([]string)
	for _, v := range vs {
		if v == value {
			return true
		}
	}
	return false
}

// The check rides the VPN in a full tunnel and a sing-box proxy session alike:
// its rule comes ahead of the user's lists in any order, the DPI sites (the
// YouTube list has www.gstatic.com) and a bypass mode's direct default. It used
// to go around the tunnel with the bypass on — a dead server passed the check,
// and where the direct path failed every server failed it.
func TestTunnelCheckRidesTheTunnelInSingbox(t *testing.T) {
	orders := [][]string{nil, {"direct", "block", "proxy"}}
	for _, mode := range []string{"proxy_all", "only_blocked", "only_selected", "bypass_countries"} {
		for _, order := range orders {
			withProbeLists(t, mode, order)
			for _, tun := range []bool{true, false} {
				probeAt, otherAt := -1, -1
				for i, r := range singboxRoutingRulesFor(tun, true) {
					m, ok := r.(map[string]interface{})
					if !ok {
						continue
					}
					if ruleHas(m, "domain", "www.gstatic.com") && m["outbound"] == "proxy" {
						probeAt = i
					} else if (ruleHas(m, "domain_suffix", "www.gstatic.com") || ruleHas(m, "domain_suffix", "gstatic.com")) && otherAt < 0 {
						otherAt = i
					}
				}
				if probeAt < 0 {
					t.Fatalf("%s %v tun=%v: no rule takes the tunnel check through the VPN", mode, order, tun)
				}
				if otherAt < 0 || otherAt < probeAt {
					t.Errorf("%s %v tun=%v: a list decides the check's name first (list %d, check %d)", mode, order, tun, otherAt, probeAt)
				}
			}
		}
	}
}

// The same in xray — proxy mode and the hybrid tunnel's own routing.
func TestTunnelCheckRidesTheTunnelInXray(t *testing.T) {
	for _, mode := range []string{"proxy_all", "only_blocked", "only_selected"} {
		for _, order := range [][]string{nil, {"direct", "block", "proxy"}} {
			withProbeLists(t, mode, order)
			probeAt, otherAt := -1, -1
			for i, r := range xrayRoutingForProxy()["rules"].([]interface{}) {
				m := r.(map[string]interface{})
				if ruleHas(m, "domain", "full:www.gstatic.com") && m["outboundTag"] == "proxy" {
					probeAt = i
				} else if (ruleHas(m, "domain", "domain:www.gstatic.com") || ruleHas(m, "domain", "domain:gstatic.com")) && otherAt < 0 {
					otherAt = i
				}
			}
			if probeAt < 0 {
				t.Fatalf("%s %v: xray has no rule taking the tunnel check through the VPN", mode, order)
			}
			if otherAt < 0 || otherAt < probeAt {
				t.Errorf("%s %v: a list decides the check's name first in xray (list %d, check %d)", mode, order, otherAt, probeAt)
			}
		}
	}
}

// Its name is looked up the way tunnelled names are, ahead of the DPI sites'
// resolver and Direct DNS: a lookup outside the tunnel would make the check
// depend on a resolver the provider may block.
func TestTunnelCheckResolvesThroughTheTunnel(t *testing.T) {
	check := func(name string, rules []interface{}, want string) {
		t.Helper()
		probeAt, otherAt := -1, -1
		for i, r := range rules {
			m, ok := r.(map[string]interface{})
			if !ok {
				continue
			}
			if ruleHas(m, "domain", "www.gstatic.com") && m["server"] == want && probeAt < 0 {
				probeAt = i
			}
			if (ruleHas(m, "domain_suffix", "www.gstatic.com") || ruleHas(m, "domain_suffix", "gstatic.com")) && otherAt < 0 {
				otherAt = i
			}
		}
		if probeAt < 0 {
			t.Fatalf("%s: the check's name has no rule to %s", name, want)
		}
		if otherAt >= 0 && otherAt < probeAt {
			t.Errorf("%s: a list resolves the check's name outside the tunnel first (%d < %d)", name, otherAt, probeAt)
		}
	}
	withProbeLists(t, "proxy_all", []string{"proxy", "direct", "block"})
	var servers []interface{}
	check("full tunnel", dnsDirectRules(&servers, "dns-remote"), "dns-remote")
	withProbeLists(t, "only_selected", nil)
	check("list-only mode", buildDNSBlockDirectDefault(nil, nil)["rules"].([]interface{}), "dns-remote")
}
