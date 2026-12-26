package enginecfg

import (
	"slices"
	"strconv"
	"strings"
)

// xrayDNSTag is the inbound tag of the queries the proxy engine's own resolver
// sends (xrayDNS). A rule at the head of the routing sends them out
// directly.
const xrayDNSTag = "vair-dns"

// xrayDNS is the resolver of a proxy session's xray while the proxy kill-switch
// holds (EngineResolves); nil otherwise, and xray then looks names up through the
// system, as it always has.
//
// Under the block that system lookup is gone. Windows resolves names in its
// DNS Client service, a program the block does not let out, so every site xray
// sent out directly — the DPI-bypass sites, the without-VPN list, and in a
// bypass routing mode nearly everything — failed with "no such host" while the
// proxied ones worked. xray's own queries are let out (the block lets the
// engines through), so it gets resolvers of its own: the bypass sites over DoH,
// as «DNS for these sites» says (bypassDNSServer, the same choice TUN makes),
// and everything else from the Direct DNS — the address set there or, for
// "system", the resolvers the system itself uses, asked by xray instead of by
// the DNS Client. Names that go through the VPN are never looked up here: the
// catch-all rule decides them before IPIfNonMatch would resolve anything, and
// the server resolves them.
func (s *Session) xrayDNS() map[string]interface{} {
	if !s.EngineResolves {
		return nil
	}
	var servers []interface{}
	if doh := bypassDoHURL(s.BypassDNS, s.IPv6); doh != "" {
		var domains []string
		for _, r := range xrayRules(classifyRules(s.BypassSites), "direct") {
			if m, ok := r.(map[string]interface{}); ok {
				if d, ok := m["domain"].([]string); ok {
					left, _ := s.splitMissingGeo(d)
					domains = append(domains, left...)
				}
			}
		}
		if len(domains) > 0 {
			// Only these names, and only here: "skipFallback" keeps other names
			// off it, and disableFallbackIfMatch below keeps these names off the
			// plain resolvers when DoH fails — a plain answer for a blocked site
			// is the one a provider forges.
			servers = append(servers, map[string]interface{}{
				"address": doh, "domains": domains, "skipFallback": true,
			})
		}
	}
	// The names only the local network knows, of its own resolvers alone: the
	// Direct DNS cannot answer them and has no business being asked.
	if !strings.EqualFold(s.DirectDNS, DirectDNSSystem) {
		for _, a := range s.systemDNS() {
			servers = append(servers, map[string]interface{}{
				"address": a, "domains": xrayLocalNames(), "skipFallback": true,
			})
		}
	}
	servers = append(servers, s.xrayDirectDNS()...)
	return map[string]interface{}{
		"tag":                    xrayDNSTag,
		"servers":                servers,
		"disableFallbackIfMatch": true,
	}
}

// applyXrayDNS gives a proxy session's config the resolver above, and the
// rule that sends its plain queries out directly — ahead of everything, the
// user's block list included: they are this engine's lookups for the direct
// route, not a site. DoH goes out on its own ("+local"), past the routing.
func (s *Session) applyXrayDNS(cfg map[string]interface{}) {
	dns := s.xrayDNS()
	if dns == nil {
		return
	}
	cfg["dns"] = dns
	if routing, ok := cfg["routing"].(map[string]interface{}); ok {
		rules, _ := routing["rules"].([]interface{})
		routing["rules"] = append([]interface{}{
			map[string]interface{}{"type": "field", "inboundTag": []string{xrayDNSTag}, "outboundTag": "direct"},
		}, rules...)
	}
}

// bypassDoHURL is bypassDNSServer's resolver in xray's form, sent from this machine
// without the routing ("+local"). Empty when the user chose Direct DNS.
func bypassDoHURL(setting, ipv6 string) string {
	addr, port, path, ok := BypassDoH(setting, ipv6)
	if !ok {
		return ""
	}
	host := addr
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != 0 {
		host += ":" + strconv.Itoa(port)
	}
	return "https+local://" + host + path
}

// xrayDirectDNS is the Direct DNS as servers xray can ask itself: the one set,
// or for "system" the system's own resolvers — and if none can be read, the
// default, which the log names.
func (s *Session) xrayDirectDNS() []interface{} {
	if strings.EqualFold(s.DirectDNS, DirectDNSSystem) {
		if addrs := s.systemDNS(); len(addrs) > 0 {
			var out []interface{}
			for _, a := range addrs {
				out = append(out, a)
			}
			return out
		}
		Logf("warning", "DNS: the system's resolvers could not be read — the proxy engine asks %s for the sites it sends out directly", DefaultDirectDNS)
		return []interface{}{DefaultDirectDNS}
	}
	d := DirectDNS(s.DirectDNS, s.IPv6)
	switch {
	case d.Type == "https":
		return []interface{}{strings.Replace(d.URL(), "https://", "https+local://", 1)}
	case d.Port != 0:
		return []interface{}{map[string]interface{}{"address": d.Host, "port": d.Port}}
	}
	return []interface{}{d.Host}
}

// systemDNS are the system's own resolvers, without the ones out on the internet
// at an IPv6 address while IPv6 is blocked.
func (s *Session) systemDNS() []string {
	if s.IPv6 != IPv6Blocked {
		return s.SystemDNS
	}
	return slices.DeleteFunc(slices.Clone(s.SystemDNS), PublicIPv6)
}

// xrayLocalNames are the local names as xray matches a domain with its
// subdomains; a bare word would match anywhere in a name. Without the reverse
// zones, which nobody connects to.
func xrayLocalNames() []string {
	var names []string
	for _, n := range dnsLocalNames {
		if !strings.HasSuffix(n, "in-addr.arpa") && !strings.HasSuffix(n, "ip6.arpa") {
			names = append(names, "domain:"+n)
		}
	}
	return names
}
