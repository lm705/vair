package core

import (
	"strings"
	"testing"
	"time"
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

// IPv6 the machine cannot deliver. A tunnel with a v6 address tells every
// program on the machine that IPv6 works; traffic the rules send DIRECT is
// dialled from here, and on a link with no v6 of its own every one of those
// dials fails instantly and is retried forever.
func TestIPv6IsRefusedWhenTheMachineHasNoneOfItsOwn(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.RoutingMode = "only_blocked" // defaults to direct
	appSettings.IPv6Mode = "tunnel"          // the user asked for v6
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	setHostV6 := func(has bool) {
		ipv6Reach.Lock()
		ipv6Reach.when, ipv6Reach.has = time.Now(), has
		ipv6Reach.Unlock()
	}
	t.Cleanup(func() {
		ipv6Reach.Lock()
		ipv6Reach.when = time.Time{}
		ipv6Reach.Unlock()
	})

	rejects := func() bool {
		for _, raw := range singboxRoutingRules(true) {
			m, ok := raw.(map[string]interface{})
			if ok && m["ip_version"] == 6 && m["action"] == "reject" {
				return true
			}
		}
		return false
	}

	setHostV6(false)
	if !rejects() {
		t.Error("no v6 on this machine and v6 that would go direct is still dialled")
	}
	setHostV6(true)
	if rejects() {
		t.Error("the machine has v6 of its own and it is being refused anyway")
	}

	// A mode that ends at the proxy carries v6 through the tunnel, where it
	// works whatever this machine can do — nothing to refuse.
	settingsMu.Lock()
	appSettings.RoutingMode = "proxy_all"
	settingsMu.Unlock()
	setHostV6(false)
	if rejects() {
		t.Error("v6 refused in a mode that would have tunnelled it")
	}
}

// In a tunnel every query on the machine arrives here, including ones the
// sniffer does not recognise — and the address Windows hands out as the
// resolver is the tunnel's own gateway, which the rule below refuses. So the
// hijack takes the port as well. A local proxy listener sees only what an
// application sent it deliberately, and answering that from the OS resolver
// would undo the point of proxying it.
func TestTheDNSHijackTakesThePortOnlyInATunnel(t *testing.T) {
	hijacksIn := func(rules []interface{}) []map[string]interface{} {
		var out []map[string]interface{}
		for _, raw := range rules {
			if m, ok := raw.(map[string]interface{}); ok && m["action"] == "hijack-dns" {
				out = append(out, m)
			}
		}
		return out
	}

	// Two plain rules, never a logical OR of the two: the engine accepts the
	// logical form and then does not apply the action, which leaves the machine
	// with no DNS at all while connections by address go on working.
	tun := hijacksIn(singboxRoutingRules(true))
	var sawProto, sawPort bool
	for _, m := range tun {
		if m["type"] != nil {
			t.Errorf("tunnel hijack %v is a compound rule; the engine ignores the action on those", m)
		}
		sawProto = sawProto || m["protocol"] == "dns"
		sawPort = sawPort || m["port"] == 53
	}
	if !sawProto || !sawPort {
		t.Errorf("tunnel hijacks = %v, want one for protocol=dns and one for port=53", tun)
	}

	proxy := hijacksIn(singboxRoutingRules(false))
	if len(proxy) != 1 {
		t.Fatalf("proxy hijacks = %v, want exactly the protocol rule", proxy)
	}
	if proxy[0]["protocol"] != "dns" || proxy[0]["type"] != nil {
		t.Errorf("proxy hijack = %v, want the plain protocol rule", proxy[0])
	}
}

// A fake address is a promise that the tunnel will carry what is sent there.
// For a captive-portal probe, the clock, a LAN name or wpad that promise is
// false, so those names have to resolve to something real — and the rule that
// says so has to come before the one that hands out fake addresses.
func TestFakeIPLetsGoOfTheNamesItWouldBreak(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	appSettings.DNSLeakProtection = true
	appSettings.RoutingMode = "proxy_all"
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	indexOf := func(dns map[string]interface{}, pred func(map[string]interface{}) bool) int {
		rules, _ := dns["rules"].([]interface{})
		for i, raw := range rules {
			if m, ok := raw.(map[string]interface{}); ok && pred(m) {
				return i
			}
		}
		return -1
	}
	isFake := func(m map[string]interface{}) bool { return m["server"] == "dns-fakeip" }
	isExcl := func(m map[string]interface{}) bool {
		sfx, _ := m["domain_suffix"].([]string)
		return len(sfx) > 0 && m["server"] == "dns-direct" && sfx[0] == fakeIPExcluded[0]
	}
	// LAN names are not FakeIP's to exclude any more: the system resolver gets
	// them ahead of every other rule, FakeIP or not.
	isLocal := func(m map[string]interface{}) bool {
		sfx, _ := m["domain_suffix"].([]string)
		return len(sfx) > 0 && m["server"] == "dns-local" && sfx[0] == "lan"
	}

	// Without FakeIP there is nothing to exclude from.
	off := buildDNSBlock(true, false)
	if indexOf(off, isExcl) >= 0 {
		t.Error("the exclusion list is emitted with FakeIP off")
	}

	on := buildDNSBlock(true, true)
	fake, excl := indexOf(on, isFake), indexOf(on, isExcl)
	if fake < 0 {
		t.Fatal("FakeIP is on and no rule hands out fake addresses")
	}
	if excl < 0 {
		t.Fatal("no exclusion list — a fake answer would break captive portals, NTP and wpad")
	}
	if excl > fake {
		t.Errorf("the exclusions come after the fake rule (%d > %d), so nothing reaches them", excl, fake)
	}
	if local := indexOf(on, isLocal); local < 0 || local > fake {
		t.Errorf("LAN names do not reach the system resolver ahead of the fake rule (%d, fake %d)", local, fake)
	}
	for _, want := range []string{"wpad", "msftconnecttest.com", "ntp.org"} {
		found := false
		for _, s := range fakeIPExcluded {
			found = found || s == want
		}
		if !found {
			t.Errorf("%q is not excluded from FakeIP", want)
		}
	}
	// The AUTO probe must NOT be here: it is supposed to go through the tunnel.
	for _, s := range fakeIPExcluded {
		if strings.Contains(autoProbeURL, s) {
			t.Errorf("%q excludes the host AUTO probes through the tunnel (%s)", s, autoProbeURL)
		}
	}
}
