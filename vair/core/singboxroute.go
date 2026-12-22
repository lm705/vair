package core

import (
	"path/filepath"
	"regexp"
	"strings"
)

// processMatchRegex turns one line of the "apps without VPN" list into the
// pattern the engine matches against a process's full path. Empty for a blank
// line.
//
// It is a regex rather than sing-box's simpler process_name for one reason:
// process_name compares byte for byte, and Windows program names are not
// written the way anyone types them. Our process picker lowercases everything
// it lists, so "Discord.exe" reached the engine as "discord.exe" and matched
// nothing, for anyone, ever — measured against sing-box 1.13.16, which finds
// the process and then rejects the name on case alone. (?i) is the whole fix;
// the rest of this function is what a regex costs.
//
// A line with a separator in it is a full path and is anchored at both ends —
// that is how two programs with the same file name are told apart. A bare name
// matches the last path component only. Without an extension it also matches
// the .exe form, so "firefox" works on both platforms, which is what the field
// has always claimed.
//
// Case is ignored on Linux too, where file names are case-sensitive. This list
// is a convenience for the person typing it, not a security boundary, and one
// behaviour is easier to explain than two.
func processMatchRegex(entry string) string {
	e := strings.TrimSpace(entry)
	if e == "" {
		return ""
	}
	if strings.ContainsAny(e, `/\`) {
		// Either separator matches either, so a Windows path pasted on Linux (or
		// the reverse) still means what it says.
		var b strings.Builder
		for _, r := range e {
			if r == '/' || r == '\\' {
				b.WriteString(`[/\\]`)
				continue
			}
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
		if isAbsProcessPath(e) {
			return `(?i)^` + b.String() + `$`
		}
		// A partial path ("Program Files\App\app.exe") still has to start where a
		// path component starts, or "bin\curl.exe" would also match "sbin\curl.exe".
		return `(?i)(^|[/\\])` + b.String() + `$`
	}
	pat := `(?i)[/\\]` + regexp.QuoteMeta(e)
	if filepath.Ext(e) == "" {
		pat += `(\.exe)?`
	}
	return pat + `$`
}

// isAbsProcessPath reports whether a line names a path from the root: a leading
// separator, or a drive letter. Written by hand rather than with filepath.IsAbs
// because the list is shared between platforms — a Windows path in a list read
// on Linux is still a Windows path.
func isAbsProcessPath(e string) bool {
	if strings.HasPrefix(e, "/") || strings.HasPrefix(e, `\`) {
		return true
	}
	return len(e) >= 2 && e[1] == ':'
}

// engineCarveOut is the rule that keeps Vair's own engines off Vair's tunnel.
//
// By path, not by name. A name is not an identity: "xray.exe" is four bytes
// anyone can call their program, and the rule hands whoever matches it a route
// around the tunnel — the one thing in the configuration that must not be
// available for the asking. The paths are the binaries we spawn, and the same
// regex the "apps without VPN" list uses (processMatchRegex) anchors them
// whole and ignores case, because Windows reports a path in whatever case it
// is written on disk while ours comes from where we found it.
//
// Before the paths are registered — in unit tests, and only there, since
// registration happens at startup before anything can connect — the rule falls
// back to the names it used to carry, so a test's configuration keeps its
// shape rather than quietly losing the carve-out.
func engineCarveOut() map[string]interface{} {
	xray, singbox := engineBins()
	var patterns []string
	for _, bin := range []string{xray, singbox} {
		if p := processMatchRegex(bin); p != "" {
			patterns = append(patterns, p)
		}
	}
	if len(patterns) == 0 {
		return map[string]interface{}{
			"process_name": []string{"xray.exe", "xray", "sing-box.exe", "sing-box"},
			"outbound":     "direct",
		}
	}
	return map[string]interface{}{
		"process_path_regex": patterns,
		"outbound":           "direct",
	}
}

// discordApps are the Discord desktop clients by file name — the app and its
// two test channels. processMatchRegex adds the .exe and ignores case.
var discordApps = []string{"Discord", "DiscordPTB", "DiscordCanary"}

// discordVoiceRule sends the Discord app's voice around a full tunnel, with
// the rest of Discord, when the bypass for sites covers Discord's voice
// servers (discord.media); nil otherwise.
//
// The names alone do not carry the voice. The app opens a WebSocket to a
// discord.media server — a name, so the bypass rule takes it direct — and is
// handed an address and a port for the voice itself, which it then speaks UDP
// to by address. A full tunnel has no name for that flow and sends it where
// the routing mode says, through the VPN: the session's WebSocket out of one
// address and its voice out of another, and voice that did not work in
// TUN + DPI. With Discord chosen for the bypass, all of its voice belongs to
// the bypass, as it already does in proxy mode (a system proxy carries no UDP).
//
// Matched by program, not by address: the voice servers sit on Google Cloud
// and Cloudflare ranges shared with everything else there, and a port range
// would take any program's UDP to those ports with it. UDP above 1023 only —
// the voice and its latency probes; the app's QUIC on 443 stays with the
// routing mode and the QUIC rule. Discord in a browser is not covered: its
// voice is the browser's, and the browser carries everything else as well.
func discordVoiceRule(dpiDomains []string) map[string]interface{} {
	if !coversDiscordVoice(dpiDomains) {
		return nil
	}
	var patterns []string
	for _, a := range discordApps {
		patterns = append(patterns, processMatchRegex(a))
	}
	return map[string]interface{}{
		"network":            "udp",
		"port_range":         []string{"1024:65535"},
		"process_path_regex": patterns,
		"outbound":           "direct",
	}
}

// coversDiscordVoice reports whether a bypass domain list takes Discord's
// voice servers — discord.media or one of its names — out of the tunnel.
func coversDiscordVoice(domains []string) bool {
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		for _, p := range []string{"domain:", "full:"} {
			d = strings.TrimPrefix(d, p)
		}
		if d == "discord.media" || strings.HasSuffix(d, ".discord.media") {
			return true
		}
	}
	return false
}

// singboxRoutingRules builds the shared sing-box route.rules array. It is
// used both by the hybrid TUN config (xray-backed protocols, where sing-box
// is only the TUN front-end) and — from Stage 6 on — by the pure-sing-box
// TUN/proxy config for Hysteria2/TUIC. The rules cover, in order: traffic
// sniffing, DNS hijack, the refusal of the tunnel's own addresses, an
// engine-process carve-out, LAN bypass, user direct-apps, RU geosite/geoip
// bypass, and user direct-domains. The caller is responsible for appending
// `final` separately.
//
// tun says which of the two the rules are for: a tunnel takes everything the
// machine sends and needs the wider DNS hijack below; a local proxy listener
// only ever sees what an application handed it on purpose.
//
// Every rule set carries a carve-out to `direct` for Vair's own engine
// binaries, both of them — by the path they were started from, so that a
// program merely NAMED xray.exe does not inherit a route around the tunnel.
//
// The live engine needs it: in the hybrid path the xray child dials the real
// VPN server, and routing that back into the tunnel is the loop this program
// spent a long time chasing. But it was built as "is there an xray child", and
// that is not the only thing running: a PING or a SPEED test starts its OWN
// engine for the configuration under test, and which binary that is depends on
// the protocol — sing-box for Hysteria2, TUIC, WireGuard and plugin-carrying
// Shadowsocks, xray for the rest. So with the tunnel up, tests were measured
// through it: sing-box-based ones always, and ALL of them while connected to a
// Hysteria2 or TUIC node, where the rule set was built without the carve-out
// at all. A measurement taken through the tunnel describes the tunnel.
func singboxRoutingRules(tun bool) []interface{} {
	// The DPI-bypass sites leave directly in every mode (see
	// singboxRoutingRulesFor).
	return singboxRoutingRulesFor(tun, true)
}

// singboxRoutingRulesFor is singboxRoutingRules with the DPI-bypass rule said
// outright. dpiDirect sends the bypass sites out directly, right after the block
// rules — while the bypass for sites runs; nil sites, no rule.
//
// On in every mode now. A full tunnel used to leave them to the routing mode:
// there every "direct" connection is one sing-box makes again from the
// physical adapter, and the bypass was thought not to work on those. It does —
// what broke it was the engine capturing the tunnel's own side of the traffic,
// fixed since (the TUN addresses are kept out of its capture): in the VM a site
// sent direct out of a full tunnel got the strategy's fakes on the wire. So the
// sites the user chose for the bypass go around the VPN in TUN as in proxy, and
// everything else follows the routing mode — kill-switch included,
// since the direct connection is the engine's own and the block lets it out.
func singboxRoutingRulesFor(tun, dpiDirect bool) []interface{} {
	allowLAN := allowLANTraffic()

	mode := routingMode()
	settingsMu.RLock()
	var directApps []string
	if !appSettings.DirectAppsDisabled {
		directApps = make([]string, len(appSettings.DirectApps))
		copy(directApps, appSettings.DirectApps)
	}
	settingsMu.RUnlock()

	// The DNS hijack. In a tunnel it also has to catch what the sniffer did not
	// recognise: everything on the machine arrives here, and a query the sniffer
	// misses would fall through to the refusal below (the tunnel's own gateway is
	// where Windows points its resolver) or out to a resolver of its own choosing.
	// Port 53 as the second arm is what sing-box's own client manual does.
	//
	// Not in proxy mode. There, only what an application deliberately sent to our
	// local listener arrives, and answering it from the OS resolver — which is
	// where the proxy configs' DNS block ends — would undo the very thing that
	// application was proxying for. A service that merely happens to live on
	// port 53 keeps working too.
	// Two plain rules rather than one logical OR of the two. The engine accepts
	// the logical form — `sing-box check` passes it — and then never applies the
	// action, so nothing is hijacked at all: every query falls through to the
	// tunnel's outbound, which in hybrid TUN is a SOCKS proxy that carries only
	// TCP, and DNS times out for the whole machine. Connections by address kept
	// working, which is what made it look like a routing problem rather than a
	// DNS one.
	hijack := []interface{}{map[string]interface{}{"protocol": "dns", "action": "hijack-dns"}}
	if tun {
		hijack = append(hijack, map[string]interface{}{"port": 53, "action": "hijack-dns"})
	}
	rules := []interface{}{
		map[string]interface{}{"action": "sniff"},
	}
	rules = append(rules, hijack...)
	rules = append(rules,
		// Nothing addressed to the tunnel itself can be routed anywhere: wherever
		// it is sent, its destination is this interface, so it arrives back here.
		// Windows hands the peer address to applications as the gateway, so a
		// program that asks its router a question — NAT-PMP on 5351 is the one
		// seen in the wild — starts a loop that runs at whatever rate the machine
		// can sustain: every turn a fresh connection, a process lookup, a rule
		// pass and a UDP socket, none of it ever reaching anything. It used to be
		// the private-address rule that sent it back round.
		//
		// The addresses one at a time, not the prefix — see tunSelfAddresses.
		// After the DNS hijack, which legitimately answers on this interface.
		map[string]interface{}{
			"ip_cidr": tunSelfAddresses(),
			"action":  "reject",
		},
	)
	// Vair's engines never travel through Vair's tunnel — not the live one
	// (that is the routing loop) and not a test's (that is a measurement of the
	// tunnel rather than of the server it is testing).
	rules = append(rules, engineCarveOut())
	// The block list goes ahead of every other user choice — the local network
	// and the apps without VPN included. It used to come after them, so a
	// program on the apps list reached a blocked site anyway, while the setting
	// said block wins over everything.
	blockRules, directRules, proxyRules := effectiveBlockRules(), effectiveDirectDomains(), effectiveProxyDomains()
	jsonOn, jsonRules := currentJSONRules()
	if jsonOn {
		// The JSON rules stand in for the lists (rules_json.go).
		blockRules, directRules, proxyRules = nil, nil, nil
	}
	// Remember what went in, so "never matched" can be told apart from "edited
	// since this connection started, not loaded yet".
	armRuleStats(blockRules, directRules, proxyRules, directApps)
	// The block list, and what keeps its place right after it wherever the
	// list order puts it (rule_order.go): the DPI sites, the local network and
	// the apps without VPN.
	blockSlot := func() {
		rules = append(rules, singboxRules(classifyRules(blockRules), "", true)...)
		// DPI bypass sits right after block and ahead of everything else: these
		// names go direct, out the physical interface, where the bypass engine can
		// act on them. Block still wins over a name that is on both lists.
		if dpiDirect {
			dpiDomains := effectiveDPIDomains()
			rules = append(rules, singboxRules(classifyRules(dpiDomains), "direct", false)...)
			// In a tunnel, the Discord app's voice goes with its voice servers' names.
			if tun {
				if r := discordVoiceRule(dpiDomains); r != nil {
					rules = append(rules, r)
				}
			}
		}
		// LAN handling: when allowed (default), private IPs bypass the tunnel so
		// printers / NAS / router admin pages still work. With kill-switch +
		// BlockLAN, even those go through proxy — usually breaks them, but it's
		// a deliberate user choice.
		if allowLAN {
			rules = append(rules,
				map[string]interface{}{"ip_is_private": true, "outbound": "direct"},
			)
		}
		// User-configured apps that bypass VPN (direct connection).
		if len(directApps) > 0 {
			var appPatterns []string
			for _, a := range directApps {
				if p := processMatchRegex(a); p != "" {
					appPatterns = append(appPatterns, p)
				}
			}
			if len(appPatterns) > 0 {
				rules = append(rules, map[string]interface{}{
					"process_path_regex": appPatterns,
					"outbound":           "direct",
				})
			}
		}
	}
	// addSuffix appends a domain_suffix rule to the given outbound. Used for the
	// mode's OWN plain-domain lists (checkExit / blocklist / GFW); the user's
	// rule lists (which can also carry IP/CIDR) go through singboxRules below.
	addSuffix := func(domains []string, outbound string) {
		var suffixes []string
		for _, d := range domains {
			if d = strings.TrimSpace(d); d != "" {
				suffixes = append(suffixes, d)
			}
		}
		if len(suffixes) > 0 {
			rules = append(rules, map[string]interface{}{"domain_suffix": suffixes, "outbound": outbound})
		}
	}
	// The user rules in the order set in Settings — block (with the above),
	// direct, proxy unless changed. Applied in every mode; entries may be
	// domains, IP/CIDR or full:/regexp:/domain: prefixes (geosite:/geoip:
	// categories are xray-only and skipped here). With the JSON rules on, they
	// come first in their own order, then what follows the block list (its
	// list empty then).
	//
	// Ahead of all of them, the tunnel check: it rides the VPN whatever the
	// lists say about its name (autoProbeHost), or it measures the direct path.
	if r := probeRouteRule(); r != nil {
		rules = append(rules, r)
	}
	if jsonOn {
		rules = append(rules, singboxJSONRules(jsonRules)...)
		blockSlot()
	} else {
		for _, list := range currentRuleOrder() {
			switch list {
			case ruleOrderBlock:
				blockSlot()
			case ruleOrderDirect:
				rules = append(rules, singboxRules(classifyRules(directRules), "direct", false)...)
			case ruleOrderProxy:
				rules = append(rules, singboxRules(classifyRules(proxyRules), "proxy", false)...)
			}
		}
	}

	switch mode {
	case "only_blocked":
		// Mode's OWN "through VPN" domains → proxy (the user's ProxyDomains are
		// already emitted above), then blocked-in-RU sets → proxy. Everything else
		// falls through to route.final = "direct" (set by applySingboxRouteMode).
		// checkIPHost() forces "check IP" through the tunnel exit.
		rules = append(rules, singboxRules(classifyRules(customBlocklistDomains()), "proxy", false)...)
		addSuffix([]string{checkIPHost()}, "proxy")
		// One rule per set that is actually attached — see singboxBlockedRuleSet.
		for _, tag := range []string{"geosite-ru-blocked", "geoip-ru-blocked"} {
			if fileExists(ruRuleSetLocalPath(tag + ".srs")) {
				rules = append(rules, map[string]interface{}{"rule_set": tag, "outbound": "proxy"})
			}
		}
	case "only_blocked_cn":
		// Default direct (route.final); blocked-in-China (GFW) → proxy. Domains
		// come from the plain-text list — no rule-sets.
		rules = append(rules, singboxRules(classifyRules(customBlocklistDomains()), "proxy", false)...)
		addSuffix(append(gfwDomains(), checkIPHost()), "proxy")
	case "only_selected":
		// Whitelist mode: only the user's own lists → proxy (already emitted
		// above); everything else falls through to route.final = "direct".
		rules = append(rules, singboxRules(classifyRules(customBlocklistDomains()), "proxy", false)...)
		addSuffix([]string{checkIPHost()}, "proxy")
	case "bypass_countries":
		// The "through VPN (URL)" lists first, as in xray: a site on one stays
		// in the tunnel even in a bypassed country's zone.
		rules = append(rules, singboxRules(classifyRules(customBlocklistDomains()), "proxy", false)...)
		// Each selected country's TLD zone goes direct (the same trick
		// category-ru uses via tld-ru; for KZ, which has no geosite set, this IS
		// the domain-level coverage)…
		ccs := bypassCountries()
		addSuffix(ccs, "direct")
		// …then one direct-rule per available rule set. Mirrors
		// singboxCountryRuleSets: a rule must only reference a rule_set that is
		// actually attached (missing local file → both are skipped).
		for _, cc := range ccs {
			for _, name := range []string{"geosite-" + cc, "geoip-" + cc} {
				if fileExists(ruRuleSetLocalPath(name + ".srs")) {
					rules = append(rules, map[string]interface{}{"rule_set": name, "outbound": "direct"})
				}
			}
		}
	}
	// Public IPv6 is refused here, at the end, when the user has asked for v6 to
	// stay off the machine. Last on purpose: everything above it that says
	// "direct" — the LAN, the apps without VPN, the bypassed countries — keeps
	// working over v6, because that traffic was never going through the tunnel
	// in the first place. What is refused is what WOULD have been tunnelled.
	//
	// A refusal rather than a silent drop: a browser races v4 and v6, and takes
	// hundreds of milliseconds to give up on silence but no time at all on an
	// answer. And a rule rather than a firewall block, so the engine's own
	// connection to a v6-only server is never caught by it.
	//
	// The same refusal is also the answer when the user asked for IPv6 and this
	// machine cannot deliver it. In the modes that default to DIRECT, everything
	// the rules did not claim is dialled from here — and on a link without IPv6
	// every one of those dials fails on the spot while the application, which
	// was told IPv6 works the moment the tunnel claimed ::/0, keeps retrying.
	// See ipv6reach.go: what is refused here is traffic that had nowhere to go.
	finalDirect := mode == "only_blocked" || mode == "only_blocked_cn" || mode == "only_selected"
	noRealV6 := finalDirect && ipv6Mode() != ipv6Direct && !hostHasGlobalIPv6()
	if ipv6Mode() == ipv6Blocked || noRealV6 {
		if noRealV6 && ipv6Mode() != ipv6Blocked {
			vlog("info", "ipv6: this machine has no address of its own, so v6 that would go direct is refused (applications fall back to v4)")
		}
		rules = append(rules, map[string]interface{}{"ip_version": 6, "action": "reject"})
	}
	return rules
}

// singboxCountryRuleSets returns the route.rule_set definitions for the given
// bypass countries' geosite/geoip sets (bypass_countries mode).
//
// The sets are referenced as LOCAL files (under binDir) rather than remote URLs:
// the remote form downloaded from raw.githubusercontent.com at start, which is
// blocked in Russia and made sing-box abort with a FATAL. refreshRoutingLists
// still tries to pull the freshest copy from upstream (best-effort, throttled);
// the embedded baselines are the fallback, so the local files are always present.
func singboxCountryRuleSets(ccs []string) []interface{} {
	var out []interface{}
	for _, cc := range ccs {
		for _, name := range []string{"geosite-" + cc, "geoip-" + cc} {
			path := ruRuleSetLocalPath(name + ".srs")
			// Skip a set whose local file is missing (no embedded baseline AND the
			// upstream unreachable) — a dangling local rule_set path is a sing-box
			// FATAL. The country then simply bypasses by whatever set IS present.
			if !fileExists(path) {
				continue
			}
			out = append(out, map[string]interface{}{
				"type":   "local",
				"tag":    name,
				"format": "binary",
				"path":   path,
			})
		}
	}
	return out
}

// singboxBlockedRuleSet returns the route.rule_set definitions for the RU-blocked
// sets (only_blocked mode), as local srs files with the same best-effort upstream
// refresh + embedded fallback as the country sets.
func singboxBlockedRuleSet() []interface{} {
	var out []interface{}
	for _, tag := range []string{"geosite-ru-blocked", "geoip-ru-blocked"} {
		// A set whose file is not there is left out, exactly as the country sets
		// are: a dangling local path is a sing-box FATAL, and a mode that cannot
		// find its list should still connect and pass everything through, not
		// refuse to start.
		path := ruRuleSetLocalPath(tag + ".srs")
		if !fileExists(path) {
			vlog("warning", "rule set %s is not on this machine — blocked-site routing runs without it", tag)
			continue
		}
		out = append(out, map[string]interface{}{
			"type": "local", "tag": tag, "format": "binary", "path": path,
		})
	}
	return out
}

// applySingboxRouteMode sets route.final and route.rule_set according to the
// active routing mode. only_blocked defaults to direct and attaches the
// ru-blocked rule-sets (matched → proxy in singboxRoutingRules); the other modes
// default to proxy, with the RU-bypass rule-sets attached for bypass_ru.
func applySingboxRouteMode(route map[string]interface{}) {
	switch routingMode() {
	case "only_blocked":
		route["final"] = "direct"
		route["rule_set"] = singboxBlockedRuleSet()
	case "only_blocked_cn", "only_selected":
		// Default direct; the domain rules already in route.rules (GFW list and/
		// or the user's own) steer traffic to the proxy. No rule-sets needed.
		route["final"] = "direct"
		delete(route, "rule_set")
	case "bypass_countries":
		route["final"] = "proxy"
		if sets := singboxCountryRuleSets(bypassCountries()); len(sets) > 0 {
			route["rule_set"] = sets
		} else {
			delete(route, "rule_set")
		}
	default: // proxy_all
		route["final"] = "proxy"
		delete(route, "rule_set")
	}
}
