package core

import (
	"strings"
	"sync/atomic"

	"vair/internal/enginecfg"
)

// Settings: DNS, the kill-switch, the tunnel, and what goes through it.

// effectiveMTU is the MTU the tunnel is given for a setting and an IPv6 mode.
// Out-of-range or unset → 9000 (the historical default the codebase shipped
// with). 576 is the smallest MTU IPv4 hosts must support; above 9000 isn't
// useful for any LAN we'll see.
//
// IPv6 needs 1280 on the link. With an IPv6 address on the tunnel — the
// default, "blocked" included — Windows refuses a smaller MTU and the tunnel
// does not start at all ("set ipv6 options: The parameter is incorrect"),
// which read like a broken engine rather than a setting.
func effectiveMTU(m int, v6mode string) int {
	if m < 576 || m > 9000 {
		return 9000
	}
	if m < 1280 && v6mode != enginecfg.IPv6Direct {
		return 1280
	}
	return m
}

// tunStack is the tunnel's TCP/IP stack as set now.
func tunStack() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.tunStack()
}

// ── DNS leak protection accessors ─────────────────────────────────
//
// Built-in defaults chosen for Russia 2026:
//
//	bootstrap = 9.9.9.9 (Quad9). Plain UDP/IP, used to resolve the VPN
//	  server hostname on startup before any tunnel exists. Quad9 is
//	  non-profit, Swiss, and historically unblocked in RU. Cloudflare
//	  was thrown off the list because of the 2025 throttling.
//
//	direct = 77.88.8.8 (Yandex). Used only for bypass traffic (RU
//	  sites, custom direct domains). Yandex always works inside RU
//	  and privacy doesn't matter for direct traffic — those queries
//	  would otherwise go to the user's ISP anyway.
//
//	remote = https://1.1.1.1/dns-query (Cloudflare DoH over IP).
//	  Used for VPN-tunnelled traffic, so RU-level throttling is
//	  irrelevant — the request goes through the proxy. We use the
//	  IP-only DoH URL to avoid the meta-DNS chicken-and-egg of
//	  "resolve dns.cloudflare.com first".
//
// The last two are DefaultDirectDNS and DefaultRemoteDNS.
const defaultBootstrapDNS = "9.9.9.9"

func dnsLeakProtectionEnabled() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.DNSLeakProtection
}

// proxyKillSwitchEnabled reports whether proxy mode should be fenced in.
func proxyKillSwitchEnabled() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.ProxyKillSwitch
}

// persistentKillSwitchEnabled reports whether the firewall-level block is
// wanted. Meaningless without the kill-switch itself, so it follows it.
func persistentKillSwitchEnabled() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.KillSwitchPersistent && appSettings.KillSwitch && appSettings.DNSLeakProtection
}

func killSwitchEnabled() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	// A block of all traffic that lets DNS leak is not a kill-switch: it
	// needs DNSLeakProtection. The UI greys this out in that case but we
	// also defend in code.
	return appSettings.DNSLeakProtection && appSettings.KillSwitch
}

func allowLANTraffic() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return !appSettings.BlockLAN
}

// routingMode returns the effective traffic policy: "proxy_all",
// "bypass_countries", "only_blocked", "only_blocked_cn" or "only_selected". When RoutingMode is unset (old settings file / fresh install)
// it's derived from the legacy RuSitesDirect toggle so behaviour is preserved.
func routingMode() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.routingMode()
}

func (s *AppSettings) routingMode() string {
	switch m := s.RoutingMode; m {
	case "only_blocked", "only_blocked_cn", "only_selected", "proxy_all":
		return m
	case "bypass_ru", "bypass_countries":
		// "bypass_ru" is the pre-2.1 name — same mode with the country set
		// hard-wired to Russia (see bypassCountries).
		return "bypass_countries"
	}
	if s.RuSitesDirect {
		return "bypass_countries"
	}
	return "proxy_all"
}

// bypassCountryOrder is the canonical order countries appear in generated
// configs (deterministic output) and in the Settings UI.
var bypassCountryOrder = []string{"ru", "cn", "ir", "kz"}

// bypassCountries returns the effective country set for the bypass-countries
// routing mode: the stored list filtered to known codes in canonical order. The
// legacy "bypass_ru" mode (and the pre-mode RuSitesDirect bool) map to Russia,
// so upgraders keep their exact behaviour. An empty list is legitimate —
// nothing goes direct (behaves like proxy_all) until a country is picked.
func (s *AppSettings) bypassCountries() []string {
	if s.RoutingMode == "bypass_ru" || (s.RoutingMode == "" && s.RuSitesDirect) {
		return []string{"ru"}
	}
	set := map[string]bool{}
	for _, c := range s.BypassCountries {
		set[strings.ToLower(strings.TrimSpace(c))] = true
	}
	var out []string
	for _, cc := range bypassCountryOrder {
		if set[cc] {
			out = append(out, cc)
		}
	}
	return out
}

// blocklistURLs returns the effective "through VPN (URL)" source list: nil when
// toggled off; otherwise the trimmed BlocklistURLs, falling back to the legacy
// single BlocklistURL while the user hasn't migrated it.
func (s *AppSettings) blocklistURLs() []string {
	if s.BlocklistURLsDisabled {
		return nil
	}
	out := trimList(s.BlocklistURLs)
	if len(out) == 0 {
		if u := strings.TrimSpace(s.BlocklistURL); u != "" {
			out = []string{u}
		}
	}
	return out
}

func currentBootstrapDNS() string {
	settingsMu.RLock()
	v := strings.TrimSpace(appSettings.BootstrapDNS)
	settingsMu.RUnlock()
	if v == "" {
		return defaultBootstrapDNS
	}
	return v
}
func currentDirectDNS() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.directDNS()
}

// staticHostsSnapshot is the user-defined hosts map as set now, the lines that
// cannot be used left out.
func staticHostsSnapshot() map[string]string {
	s := settingsNow()
	return staticHostsOf(&s)
}

// warnBadStaticHosts names the lines left out, once for each set of them — they
// are read more than once for one connection.
var lastBadStaticHosts atomic.Value

func warnBadStaticHosts(lines string) {
	if prev, _ := lastBadStaticHosts.Load().(string); prev == lines {
		return
	}
	lastBadStaticHosts.Store(lines)
	vlog("warning", "static hosts left out — the address is not an IP address: %s", lines)
}

func ipv6Mode() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.ipv6()
}

// ipv6InTunnel reports whether the TUN interface should take an IPv6 address
// and the routes that come with it. True for both blocked and tunnel: blocking
// is done by holding the route and refusing, not by leaving it to the physical
// interface.
func ipv6InTunnel() bool { return ipv6Mode() != enginecfg.IPv6Direct }
