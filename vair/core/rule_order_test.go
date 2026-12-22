package core

import (
	"strings"
	"testing"
)

func withRuleOrderLists(t *testing.T, order, block, direct, proxy []string) {
	t.Helper()
	settingsMu.Lock()
	saved := appSettings
	appSettings.RuleOrder = order
	appSettings.BlockDomains, appSettings.DirectDomains, appSettings.ProxyDomains = block, direct, proxy
	appSettings.BlockDomainsDisabled, appSettings.DirectDomainsDisabled, appSettings.ProxyDomainsDisabled = false, false, false
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
}

// position of the first rule mentioning a value, -1 when none does.
func rulePos(rules []interface{}, value string) int {
	for i, r := range rules {
		if strings.Contains(e26ToJSON(r), `"`+value) {
			return i
		}
	}
	return -1
}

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

func TestRuleOrderInBothEngines(t *testing.T) {
	block, direct, proxy := []string{"blocked.example"}, []string{"direct.example"}, []string{"proxied.example"}

	// The default: block, then the DPI sites and the local network, then direct,
	// then proxy — as before.
	withRuleOrderLists(t, nil, block, direct, proxy)
	xr := xrayRoutingForProxy()["rules"].([]interface{})
	if !(rulePos(xr, "domain:blocked.example") < rulePos(xr, "geoip:private") &&
		rulePos(xr, "geoip:private") < rulePos(xr, "domain:direct.example") &&
		rulePos(xr, "domain:direct.example") < rulePos(xr, "domain:proxied.example")) {
		t.Errorf("default xray order: %s", e26ToJSON(xr))
	}

	// Exceptions first: through VPN, then without, then block with the local
	// network still right after it.
	withRuleOrderLists(t, []string{"proxy", "direct", "block"}, block, direct, proxy)
	xr = xrayRoutingForProxy()["rules"].([]interface{})
	if !(rulePos(xr, "domain:proxied.example") < rulePos(xr, "domain:direct.example") &&
		rulePos(xr, "domain:direct.example") < rulePos(xr, "domain:blocked.example") &&
		rulePos(xr, "domain:blocked.example") < rulePos(xr, "geoip:private")) {
		t.Errorf("xray order proxy,direct,block: %s", e26ToJSON(xr))
	}
	sb := singboxRoutingRules(true)
	if !(rulePos(sb, "proxied.example") < rulePos(sb, "direct.example") &&
		rulePos(sb, "direct.example") < rulePos(sb, "blocked.example") &&
		rulePos(sb, "blocked.example") < rulePos(sb, "ip_is_private")) {
		t.Errorf("sing-box order proxy,direct,block: %s", e26ToJSON(sb))
	}
}

// A site that goes through the tunnel is never looked up outside it: with the
// through-VPN list checked first, its DNS rule comes first too — in a tunnel
// with leak protection, with FakeIP on and off.
func TestRuleOrderInDNS(t *testing.T) {
	block, direct, proxy := []string{"blocked.example"}, []string{"example"}, []string{"proxied.example"}
	settingsMu.Lock()
	prevLeak, prevFake := appSettings.DNSLeakProtection, appSettings.FakeIPDisabled
	appSettings.DNSLeakProtection = true
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.DNSLeakProtection, appSettings.FakeIPDisabled = prevLeak, prevFake
		settingsMu.Unlock()
	})
	for _, fake := range []bool{false, true} {
		withRuleOrderLists(t, nil, block, direct, proxy)
		rules := buildDNSBlock(true, fake)["rules"].([]interface{})
		if p, d := rulePos(rules, "proxied.example"), rulePos(rules, "example\"]"); p >= 0 && p < d {
			t.Errorf("fakeip=%v default order: the through-VPN names come first: %s", fake, e26ToJSON(rules))
		}
		withRuleOrderLists(t, []string{"proxy", "direct", "block"}, block, direct, proxy)
		rules = buildDNSBlock(true, fake)["rules"].([]interface{})
		p, d := rulePos(rules, "proxied.example"), rulePos(rules, "example\"]")
		if p < 0 || p > d {
			t.Errorf("fakeip=%v proxy first: through-VPN DNS at %d, without-VPN at %d: %s", fake, p, d, e26ToJSON(rules))
		}
	}
}

// The engine takes the reordered configuration.
func TestRuleOrderConfigPassesSingbox(t *testing.T) {
	_, singbox := e26Engines(t)
	if singbox == "" {
		t.Skip("sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_SINGBOX unset")
	}
	withRuleOrderLists(t, []string{"direct", "proxy", "block"}, []string{"blocked.example"}, []string{"direct.example", "10.0.0.0/8"}, []string{"proxied.example"})
	n := mustNode(t, "hy2://pw@1.2.3.4:443?sni=a.example.com")
	for label, cfg := range map[string]map[string]interface{}{
		"tun":   buildSingboxTUNConfig(n, "vair-test"),
		"proxy": buildSingboxProxyConfig(n, 18888, 18889),
	} {
		if msg := e26Check(t, "singbox", singbox, cfg); msg != "" {
			t.Errorf("sing-box rejects the %s config: %s", label, msg)
		}
	}
}
