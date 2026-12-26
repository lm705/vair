package enginecfg

import (
	"maps"
	"net"

	"vair/internal/link"
)

// Who looks a site's name up when a program hands sing-box the name itself: at
// the local proxy, at a tunnel's proxy for the other devices, in a test. Most
// protocols send the name on and the VPN server looks it up. Some cannot, and
// what goes out directly has nobody else to ask.

// ResolvesSites reports whether sing-box has to look the sites' names up before
// it sends anything out by n. A WireGuard server is sent packets, and SOCKS4 a
// request with room for an address only. Left to itself sing-box asks the
// module's default resolver, which in a proxy session is the system's: every
// site opened over WireGuard was named to the provider.
func ResolvesSites(n *link.Node) bool {
	if n.Kind == link.KindWireGuard {
		return true
	}
	return n.JSON != nil && n.JSON.Engine == "singbox" && n.JSON.Protocol == "socks" &&
		link.JSONStr(n.JSON.Outbound["version"]) == "4"
}

// resolveThroughVPN has the names of what goes to the VPN looked up by the
// remote server, through the VPN: ahead of every rule that sends something
// there the same conditions with a lookup, and one at the end when the rest goes
// there too. Not by the DNS rules, which know a site by its name alone, while a
// route can choose it by port or by program.
func (o *Options) resolveThroughVPN(route, dns map[string]interface{}) {
	rules, _ := route["rules"].([]interface{})
	out := make([]interface{}, 0, 2*len(rules)+1)
	for _, raw := range rules {
		if r, _ := raw.(map[string]interface{}); r["outbound"] == "proxy" {
			out = append(out, remoteLookup(r)...)
		}
		out = append(out, raw)
	}
	if route["final"] == "proxy" {
		out = append(out, remoteLookup(map[string]interface{}{})...)
	}
	route["rules"] = out

	servers, _ := dns["servers"].([]interface{})
	for _, raw := range servers {
		if m, _ := raw.(map[string]interface{}); m["tag"] == "dns-remote" {
			return
		}
	}
	dns["servers"] = append(servers, o.remoteDNSServer())
}

// chosenDNSAnswers reports whether the names behind the tunnel are asked of a
// Remote DNS the user picked in the default's place. Then its answers are what
// is connected to: a server that filters, or that gives addresses of its own, is
// picked for them. Two shortcuts would put the VPN server's resolver in its
// place: a placeholder address (FakeIP), which sends the name on, and xray
// reading the name out of the traffic (XrayBehindTUN).
func (s *Session) chosenDNSAnswers() bool {
	d, ok := ParseDNSServer(s.RemoteDNS)
	def, _ := ParseDNSServer(DefaultRemoteDNS)
	if !ok || d == def {
		return false
	}
	switch s.Mode {
	case "only_blocked", "only_blocked_cn", "only_selected":
		return true
	}
	return s.LeakProtection
}

// resolveRemoteDNS has the Remote DNS, when it is set by its name, looked up by
// the default one, through the VPN too. Needed where the way out cannot send a
// name on (ResolvesSites): the lookup came back to the very server being looked
// up, sing-box refused the loop, and no name was found at all; in a proxy
// session the system was asked instead.
func resolveRemoteDNS(dns map[string]interface{}) {
	servers, _ := dns["servers"].([]interface{})
	for _, raw := range servers {
		m, _ := raw.(map[string]interface{})
		if host, _ := m["server"].(string); m["tag"] != "dns-remote" || net.ParseIP(host) != nil {
			continue
		}
		m["domain_resolver"] = "dns-remote-name"
		d, _ := ParseDNSServer(DefaultRemoteDNS)
		first := d.singbox("dns-remote-name")
		first["detour"] = "proxy"
		dns["servers"] = append(servers, first)
		return
	}
}

// remoteLookup is what goes ahead of a rule that sends something to the VPN: the
// lookup, and a refusal of what the server answered with "no address", which is
// how filtering servers block a name. That connection would be made to the VPN
// server itself.
func remoteLookup(rule map[string]interface{}) []interface{} {
	conditions := maps.Clone(rule)
	delete(conditions, "outbound")
	return []interface{}{
		resolveWith("dns-remote", conditions),
		map[string]interface{}{"ip_cidr": []string{"0.0.0.0/32", "::/128"}, "action": "reject"},
	}
}

// PinInbound sends what comes in at a listener of a sing-box proxy session to
// the VPN, ahead of every other rule. exit is the last server.
func PinInbound(cfg map[string]interface{}, inbound string, exit *link.Node) {
	route, _ := cfg["route"].(map[string]interface{})
	rules, _ := route["rules"].([]interface{})
	if rules == nil {
		return
	}
	rule := map[string]interface{}{"inbound": []string{inbound}, "outbound": "proxy"}
	pinned := []interface{}{rule}
	if ResolvesSites(exit) {
		pinned = append(remoteLookup(rule), rule)
	}
	route["rules"] = append(pinned, rules...)
}

// resolveWith turns conditions into the rule that looks a name up with server.
// It changes nothing about where the connection goes, and does nothing to one
// that is already to an address.
func resolveWith(server string, conditions map[string]interface{}) map[string]interface{} {
	conditions["action"], conditions["server"] = "resolve", server
	return conditions
}

// bypassLookup are the rules that ask «DNS for these sites» for the names of the
// DPI bypass's sites, ahead of the ones that send them out directly; none when
// the setting is Direct DNS, which such a name is asked of anyway.
func (s *Session) bypassLookup() []interface{} {
	if s.bypassDNSServer() == nil {
		return nil
	}
	return resolveRules(s.BypassSites, "dns-dpi")
}

// resolveRules are the rules that look the names in entries up with server.
func resolveRules(entries []string, server string) []interface{} {
	rules := dnsListRules(entries, server)
	for _, r := range rules {
		resolveWith(server, r.(map[string]interface{}))
	}
	return rules
}
