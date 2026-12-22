package core

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"vair/internal/link"
)

// DNS follows routing. A site the routing mode sends direct is looked up by
// the direct resolver, where the user is; a site it sends through the tunnel,
// through the tunnel. The country mode read the switch it replaced and sent
// every bypassed site's lookup abroad; the China and selected-sites modes
// resolved everything through the tunnel.
func TestDNSFollowsTheRoutingMode(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	build := func(mode string, countries, proxy []string) string {
		settingsMu.Lock()
		appSettings.RoutingMode, appSettings.BypassCountries = mode, countries
		appSettings.RuSitesDirect = false
		appSettings.ProxyDomains, appSettings.ProxyDomainsDisabled = proxy, false
		appSettings.DirectDomains, appSettings.StaticHosts = nil, nil
		settingsMu.Unlock()
		b, _ := json.Marshal(buildDNSBlock(true, false))
		return string(b)
	}

	cfg := build("bypass_countries", []string{"ru", "kz"}, nil)
	if !strings.Contains(cfg, `"domain_suffix":["ru","kz"],"server":"dns-direct"`) {
		t.Errorf("bypassed countries are not looked up directly:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"final":"dns-remote"`) {
		t.Errorf("the country mode's default lookup is not through the tunnel:\n%s", cfg)
	}

	cfg = build("only_selected", nil, []string{"example.org"})
	if !strings.Contains(cfg, `"final":"dns-direct"`) || !strings.Contains(cfg, `"example.org"`) {
		t.Errorf("the selected-sites mode does not resolve direct by default and the list through the tunnel:\n%s", cfg)
	}

	cfg = build("proxy_all", nil, nil)
	if strings.Contains(cfg, `"server":"dns-direct"`) && strings.Contains(cfg, `"domain_suffix":["ru"`) {
		t.Errorf("everything-through-VPN still sends a country direct:\n%s", cfg)
	}
}

// Without leak protection the names of the tunnelled sites go to the system
// resolver — that is what the switch is for — and nothing else changes: the
// names that go direct anyway still go to Direct DNS, the static hosts still
// answer, and with IPv6 blocked the answers are still IPv4 only. With the
// switch off these two modes used to get a module with the system resolver
// and nothing else.
func TestDNSWithoutLeakProtectionKeepsWhatIsNotALeak(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	build := func(mode, direct string) string {
		settingsMu.Lock()
		appSettings.RoutingMode, appSettings.BypassCountries = mode, []string{"ru"}
		appSettings.RuSitesDirect = false
		appSettings.DirectDomains, appSettings.DirectDomainsDisabled = []string{"corp.example"}, false
		appSettings.StaticHosts = map[string]string{"vpn.example.test": "203.0.113.9"}
		appSettings.IPv6Mode = ""
		appSettings.DirectDNS = direct
		settingsMu.Unlock()
		b, _ := json.Marshal(buildDNSBlock(false, false))
		return string(b)
	}
	for _, mode := range []string{"proxy_all", "bypass_countries"} {
		cfg := build(mode, "")
		for _, want := range []string{
			`"final":"dns-local"`, // the tunnelled names: the system resolver
			`"domain_suffix":["corp.example"],"server":"dns-direct"`, // the without-VPN list: Direct DNS
			`"server":"dns-hosts"`,                                 // static hosts
			`"strategy":"ipv4_only"`,                               // IPv6 blocked: no AAAA answers
			`"server":"77.88.8.8","tag":"dns-direct","type":"udp"`, // Direct DNS as set
		} {
			if !strings.Contains(cfg, want) {
				t.Errorf("%s without leak protection: no %s in\n%s", mode, want, cfg)
			}
		}
		if strings.Contains(cfg, `dns-remote`) {
			t.Errorf("%s without leak protection resolves through the tunnel — that is leak protection:\n%s", mode, cfg)
		}
	}
	if cfg := build("bypass_countries", ""); !strings.Contains(cfg, `"domain_suffix":["ru"],"server":"dns-direct"`) {
		t.Errorf("the bypassed countries are not sent to Direct DNS without leak protection:\n%s", cfg)
	}
	// Direct DNS set to the system resolver.
	if cfg := build("proxy_all", "system"); !strings.Contains(cfg, `{"tag":"dns-direct","type":"local"}`) {
		t.Errorf("Direct DNS = system is not the system resolver:\n%s", cfg)
	}
}

// The DNS rules take the user's lists in the order routing does: without VPN,
// then through VPN, then the mode's own lists. A site on the without-VPN list
// and on the blocked list is reached directly, and its name was looked up
// abroad through the tunnel; a through-VPN site in a bypassed country's zone
// goes through the tunnel, and its name went to Direct DNS — to the provider.
// And the entries are read the way routing reads them: "full:" and "regexp:"
// went in as suffixes and matched nothing.
func TestDNSTakesTheUserListsInTheRoutingOrder(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	build := func(mode string, protect bool) string {
		settingsMu.Lock()
		appSettings.RoutingMode, appSettings.BypassCountries = mode, []string{"ru"}
		appSettings.RuSitesDirect = false
		appSettings.DirectDomains, appSettings.DirectDomainsDisabled = []string{"shop.example", "10.1.0.0/16"}, false
		appSettings.ProxyDomains, appSettings.ProxyDomainsDisabled = []string{"news.ru", "full:exact.example", "regexp:^cdn[0-9]+[.]example$"}, false
		appSettings.StaticHosts = nil
		settingsMu.Unlock()
		b, _ := json.Marshal(buildDNSBlock(protect, false))
		return string(b)
	}
	before := func(cfg, first, second string) bool {
		i, j := strings.Index(cfg, first), strings.Index(cfg, second)
		return i >= 0 && j >= 0 && i < j
	}

	cfg := build("only_blocked", true)
	// The tunnel check's name goes ahead of both (autoProbeHost); the lists
	// keep their order after it.
	if !before(cfg, `"domain_suffix":["shop.example"],"server":"dns-direct"`, `"domain_suffix":["news.ru"],"server":"dns-remote"`) {
		t.Errorf("only_blocked: the without-VPN list is not ahead of the tunnelled lists:\n%s", cfg)
	}
	for _, want := range []string{
		`"domain":["exact.example"],"server":"dns-remote"`,
		`"domain_regex":["^cdn[0-9]+[.]example$"],"server":"dns-remote"`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("only_blocked: no %s in\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, `full:`) || strings.Contains(cfg, `regexp:`) || strings.Contains(cfg, `10.1.0.0/16`) {
		t.Errorf("only_blocked: a raw entry went into a DNS rule:\n%s", cfg)
	}

	for _, c := range []struct {
		protect   bool
		tunnelled string
	}{{true, "dns-remote"}, {false, "dns-local"}} {
		cfg := build("bypass_countries", c.protect)
		proxyRule := `"domain_suffix":["news.ru"],"server":"` + c.tunnelled + `"`
		if !before(cfg, proxyRule, `"domain_suffix":["ru"],"server":"dns-direct"`) {
			t.Errorf("bypass (protection %v): a through-VPN site in a bypassed zone is not resolved with the tunnelled names:\n%s", c.protect, cfg)
		}
		if !before(cfg, `"domain_suffix":["shop.example"],"server":"dns-direct"`, proxyRule) {
			t.Errorf("bypass (protection %v): the without-VPN list is not first:\n%s", c.protect, cfg)
		}
	}
}

// Leak protection holds DNS in by itself. The engine's DNS filter — strict_route,
// which on Windows is WFP filters that stop port 53 everywhere but the tunnel —
// followed the kill-switch, so with protection on and the kill-switch off
// Windows still sent every lookup to the physical adapter's resolver as well: a
// trace of the adapter showed the tunnelled names reaching the provider's
// resolver while the switch said they could not.
func TestLeakProtectionHoldsDNSInWithoutTheKillSwitch(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("strict_route is the Windows DNS filter; the Linux config drops it")
	}
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	hy2, err := link.ParseNode("hysteria2://letmein@example.org:443?sni=example.org#udp")
	if err != nil {
		t.Fatal(err)
	}
	strict := func(cfg map[string]interface{}) interface{} {
		for _, raw := range cfg["inbounds"].([]interface{}) {
			if in, ok := raw.(map[string]interface{}); ok && in["type"] == "tun" {
				return in["strict_route"]
			}
		}
		return nil
	}
	for _, c := range []struct{ protect, ks bool }{{true, false}, {true, true}, {false, false}, {false, true}} {
		settingsMu.Lock()
		appSettings.DNSLeakProtection, appSettings.KillSwitch = c.protect, c.ks
		settingsMu.Unlock()
		for name, cfg := range map[string]map[string]interface{}{
			"hybrid": buildHybridTUNConfig("vair-test", "203.0.113.139", 10819, 10818, false),
			"pure":   buildSingboxTUNConfig(hy2, "vair-test"),
		} {
			if got := strict(cfg); got != c.protect {
				t.Errorf("%s, protection %v, kill-switch %v: strict_route = %v, want %v", name, c.protect, c.ks, got, c.protect)
			}
		}
	}
}

// Names only the local network knows go to the system resolver in every
// module, and nothing else rides along: not the reverse lookups of public
// addresses, which say who one is talking to. Before, "printer.lan" and the
// reverse names of the private addresses went to the Remote DNS — a public
// resolver that cannot answer them — and with FakeIP every reverse lookup,
// public ones included, went around the tunnel to the Direct DNS.
func TestLocalNamesGoToTheSystemResolverAndNothingElse(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	for _, c := range []struct {
		mode          string
		protect, fake bool
	}{
		{"proxy_all", true, false}, {"proxy_all", true, true}, {"proxy_all", false, false},
		{"bypass_countries", true, true}, {"only_blocked", true, false}, {"only_selected", false, false},
	} {
		settingsMu.Lock()
		appSettings.RoutingMode, appSettings.BypassCountries = c.mode, []string{"ru"}
		appSettings.StaticHosts, appSettings.DirectDomains, appSettings.ProxyDomains = nil, nil, nil
		settingsMu.Unlock()
		dns := buildDNSBlock(c.protect, c.fake)
		b, _ := json.Marshal(dns)
		cfg := string(b)
		local := false
		for _, raw := range dns["rules"].([]interface{}) {
			m, _ := raw.(map[string]interface{})
			sfx, _ := m["domain_suffix"].([]string)
			for _, s := range sfx {
				if s == "arpa" || s == "in-addr.arpa" || s == "ip6.arpa" {
					t.Errorf("%s (protection %v, FakeIP %v): %q in a rule to %v — every reverse lookup goes there", c.mode, c.protect, c.fake, s, m["server"])
				}
				if s == "lan" {
					local = m["server"] == "dns-local"
				}
			}
		}
		if !local {
			t.Errorf("%s (protection %v, FakeIP %v): LAN names do not go to the system resolver:\n%s", c.mode, c.protect, c.fake, cfg)
		}
		for _, want := range []string{`"168.192.in-addr.arpa"`, `"16.172.in-addr.arpa"`, `"31.172.in-addr.arpa"`, `"home.arpa"`, `{"tag":"dns-local","type":"local"}`} {
			if !strings.Contains(cfg, want) {
				t.Errorf("%s (protection %v, FakeIP %v): no %s in\n%s", c.mode, c.protect, c.fake, want, cfg)
			}
		}
	}
}
