package enginecfg

// countryGeositeXray maps a bypass country to its xray geosite tag; countries
// absent here have no domain list (IP-only bypass — currently KZ).
var countryGeositeXray = map[string]string{
	"ru": "geosite:category-ru",
	"cn": "geosite:cn",
	"ir": "geosite:category-ir",
}

// xrayRouting returns the routing block of a proxy session.
func (s *Session) xrayRouting() map[string]interface{} {
	// User rules first, at a fixed priority: block → direct → proxy. Applied in
	// EVERY mode (a proxy rule forces a site through the VPN even in a bypass
	// mode; a direct rule keeps one out even in proxy_all). Entries may be
	// domains, IP/CIDR or geosite:/geoip:/full:/regexp: (see classifyRules).
	//
	// Block goes ahead of everything, the local network included: the setting
	// says it wins over every other rule, and an address on the LAN that the
	// user listed there is one they meant to block.
	blockRules, directRules, proxyRules := s.UsedLists()
	var rules []interface{}
	// The DPI-bypass sites, right after block as in the tunnel's rules: out
	// directly, from this engine's own freedom outbound, where the bypass
	// engine acts on them. This is the path for whatever reaches the local
	// proxy anyway — a program set to use it, a name past the system skip
	// list, and every one of them when the proxy kill-switch holds direct
	// connections in. Then the local network, its names with it: a program hands
	// the proxy "printer.lan" and not the address, and the VPN server, which was
	// asked for it, neither knows the name nor has any business hearing it.
	afterBlock := func() {
		for _, g := range s.bypassGroups() {
			rules = append(rules, xrayRules(classifyRules(g.sites), g.outbound())...)
		}
		rules = append(rules,
			map[string]interface{}{"type": "field", "domain": xrayLocalNames(), "outboundTag": "direct"},
			map[string]interface{}{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "direct"},
		)
	}
	// Ahead of every list, the tunnel check, which has to ride the VPN
	// (CheckTarget): www.gstatic.com is on the YouTube list, and a user's
	// without-VPN list may have gstatic.com.
	if r := s.checkXrayRule(); r != nil {
		rules = append(rules, r)
	}
	if s.IPv6 == IPv6Blocked {
		rules = append(rules, refusePublicIPv6Xray())
	}
	if s.JSON {
		rules = append(rules, xrayJSONRules(s.JSONRules)...)
		afterBlock()
	} else {
		// The three lists in the order set in Settings (rule_order.go); block,
		// the DPI sites and the local network after it, then direct, then proxy
		// unless changed.
		for _, list := range s.ruleOrder() {
			switch list {
			case ruleOrderBlock:
				rules = append(rules, xrayRules(classifyRules(blockRules), "block")...)
				afterBlock()
			case ruleOrderDirect:
				rules = append(rules, xrayRules(classifyRules(directRules), "direct")...)
			case ruleOrderProxy:
				rules = append(rules, xrayRules(classifyRules(proxyRules), "proxy")...)
			}
		}
	}

	switch s.Mode {
	case "only_blocked":
		// Default direct; only blocked-in-RU resources go through the VPN. A list
		// that has not been downloaded is left out below (withoutMissingGeo).
		// Mode's OWN proxy domains (the user's ProxyDomains are already emitted
		// above). CheckIPHost forces "check IP" through the tunnel exit.
		extra := append(s.listDomains(), s.CheckIPHost)
		rules = append(rules, xrayRules(classifyRules(extra), "proxy")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "domain": []string{"ext:geosite-ru-blocked.dat:ru-blocked"}, "outboundTag": "proxy"},
			map[string]interface{}{"type": "field", "ip": []string{"ext:geoip-ru-blocked.dat:ru-blocked"}, "outboundTag": "proxy"},
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
		)
	case "only_blocked_cn":
		// Default direct; only resources blocked in China (the community GFW list)
		// go through the VPN.
		extra := append(s.gfwDomains(), s.listDomains()...)
		extra = append(extra, s.CheckIPHost)
		rules = append(rules, xrayRules(classifyRules(extra), "proxy")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
		)
	case "only_selected":
		// Whitelist mode: only the user's own lists ride the VPN (already emitted
		// above); everything else goes direct.
		extra := append(s.listDomains(), s.CheckIPHost)
		rules = append(rules, xrayRules(classifyRules(extra), "proxy")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
		)
	case "bypass_countries":
		// The "through VPN (URL)" lists first, like the typed through-VPN list
		// above them: a site on one stays in the tunnel even in a bypassed
		// country's zone. They used to be shown in this mode and not applied.
		rules = append(rules, xrayRules(classifyRules(s.listDomains()), "proxy")...)
		// Everything through the VPN except the selected countries' sites. Three
		// matchers per country: its TLD zone (domain:<cc> — the same trick
		// category-ru itself uses via tld-ru; for KZ, which has no geosite
		// category, this IS the domain-level coverage), its geosite category
		// where one exists, and its geoip ranges. The embedded .dat files cover
		// every country, so no extra data is needed on the xray side.
		var domains, ips []string
		for _, cc := range s.Countries {
			domains = append(domains, "domain:"+cc)
			if g, ok := countryGeositeXray[cc]; ok {
				domains = append(domains, g)
			}
			ips = append(ips, "geoip:"+cc)
		}
		if len(domains) > 0 {
			rules = append(rules, map[string]interface{}{"type": "field", "domain": domains, "outboundTag": "direct"})
		}
		if len(ips) > 0 {
			rules = append(rules, map[string]interface{}{"type": "field", "ip": ips, "outboundTag": "direct"})
		}
		rules = append(rules,
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
		)
	default: // proxy_all
		rules = append(rules,
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
		)
	}
	return map[string]interface{}{
		"domainStrategy": "IPIfNonMatch",
		"rules":          s.withoutMissingGeo(rules),
	}
}
