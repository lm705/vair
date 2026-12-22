package core

// countryGeositeXray maps a bypass country to its xray geosite tag; countries
// absent here have no domain list (IP-only bypass — currently KZ).
var countryGeositeXray = map[string]string{
	"ru": "geosite:category-ru",
	"cn": "geosite:cn",
	"ir": "geosite:category-ir",
}

// xrayRoutingForProxy returns the routing block used in persistent (proxy /
// hybrid TUN) sessions. Snapshots the settings under lock so we don't race
// against settings mutations mid-build.
func xrayRoutingForProxy() map[string]interface{} {
	refreshRoutingLists("xray")
	mode := routingMode()

	// User rules first, at a fixed priority: block → direct → proxy. Applied in
	// EVERY mode (a proxy rule forces a site through the VPN even in a bypass
	// mode; a direct rule keeps one out even in proxy_all). Entries may be
	// domains, IP/CIDR or geosite:/geoip:/full:/regexp: (see classifyRules).
	//
	// Block goes ahead of everything, the local network included: the setting
	// says it wins over every other rule, and an address on the LAN that the
	// user listed there is one they meant to block.
	blockRules, directRules, proxyRules := effectiveBlockRules(), effectiveDirectDomains(), effectiveProxyDomains()
	jsonOn, jsonRules := currentJSONRules()
	if jsonOn {
		// The JSON rules stand in for the lists; nothing of the lists is
		// applied, so nothing of them is counted either.
		blockRules, directRules, proxyRules = nil, nil, nil
	}
	// nil apps: xray has no process matching, so an app rule is not in effect
	// here even when the list is full.
	armRuleStatsProxy(blockRules, directRules, proxyRules)
	var rules []interface{}
	// The DPI-bypass sites, right after block as in the tunnel's rules: out
	// directly, from this engine's own freedom outbound, where the bypass
	// engine acts on them. This is the path for whatever reaches the local
	// proxy anyway — a program set to use it, a name past the system skip
	// list, and every one of them when the proxy kill-switch holds direct
	// connections in. Then the local network.
	afterBlock := func() {
		rules = append(rules, xrayRules(classifyRules(effectiveDPIDomains()), "direct")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "direct"},
		)
	}
	// Ahead of every list, the tunnel check, which has to ride the VPN
	// (autoProbeHost): www.gstatic.com is on the YouTube list, and a user's
	// without-VPN list may have gstatic.com.
	if r := probeXrayRule(); r != nil {
		rules = append(rules, r)
	}
	if jsonOn {
		rules = append(rules, xrayJSONRules(jsonRules)...)
		afterBlock()
	} else {
		// The three lists in the order set in Settings (rule_order.go); block,
		// the DPI sites and the local network after it, then direct, then proxy
		// unless changed.
		for _, list := range currentRuleOrder() {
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

	switch mode {
	case "only_blocked":
		// Default direct; only blocked-in-RU resources go through the VPN.
		// Mode's OWN proxy domains (the user's ProxyDomains are already emitted
		// above). checkIPHost() forces "check IP" through the tunnel exit.
		extra := append(customBlocklistDomains(), checkIPHost())
		rules = append(rules, xrayRules(classifyRules(extra), "proxy")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "domain": []string{"ext:geosite-ru-blocked.dat:ru-blocked"}, "outboundTag": "proxy"},
			map[string]interface{}{"type": "field", "ip": []string{"ext:geoip-ru-blocked.dat:ru-blocked"}, "outboundTag": "proxy"},
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
		)
	case "only_blocked_cn":
		// Default direct; only resources blocked in China (the community GFW list)
		// go through the VPN.
		extra := append(gfwDomains(), customBlocklistDomains()...)
		extra = append(extra, checkIPHost())
		rules = append(rules, xrayRules(classifyRules(extra), "proxy")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
		)
	case "only_selected":
		// Whitelist mode: only the user's own lists ride the VPN (already emitted
		// above); everything else goes direct.
		extra := append(customBlocklistDomains(), checkIPHost())
		rules = append(rules, xrayRules(classifyRules(extra), "proxy")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
		)
	case "bypass_countries":
		// The "through VPN (URL)" lists first, like the typed through-VPN list
		// above them: a site on one stays in the tunnel even in a bypassed
		// country's zone. They used to be shown in this mode and not applied.
		rules = append(rules, xrayRules(classifyRules(customBlocklistDomains()), "proxy")...)
		// Everything through the VPN except the selected countries' sites. Three
		// matchers per country: its TLD zone (domain:<cc> — the same trick
		// category-ru itself uses via tld-ru; for KZ, which has no geosite
		// category, this IS the domain-level coverage), its geosite category
		// where one exists, and its geoip ranges. The embedded .dat files cover
		// every country, so no extra data is needed on the xray side.
		var domains, ips []string
		for _, cc := range bypassCountries() {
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
		"rules":          rules,
	}
}

// xrayRoutingAllProxy sends everything to the proxy outbound (private IPs direct
// as a safety net). Used for the hybrid-TUN xray child, where sing-box has
// already decided proxy-vs-direct and the child must not re-split.
func xrayRoutingAllProxy() map[string]interface{} {
	return map[string]interface{}{
		"domainStrategy": "AsIs",
		"rules": []interface{}{
			map[string]interface{}{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "direct"},
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
		},
	}
}
