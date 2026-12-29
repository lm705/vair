package enginecfg

import (
	"maps"
	"slices"
	"strings"

	"vair/internal/link"
)

// The UDP a server does not carry.
//
// An engine drops such a packet without a word to the program. In a tunnel a
// browser's HTTP/3 requests die then and the site fails to load, even though it
// works in proxy mode, where the browser speaks only TCP to the HTTP proxy. So the
// tunnel answers in its place, and the program falls back to TCP.

// uncarriedUDP is that UDP as the conditions of a rule, nil when the way out of
// nodes carries all of it.
func uncarriedUDP(nodes []*link.Node) map[string]interface{} {
	switch {
	case noUDP(nodes):
		return map[string]interface{}{"network": "udp"}
	case refusesQUIC(nodes):
		return map[string]interface{}{"network": "udp", "port": 443}
	}
	return nil
}

// noUDP reports whether the way out of nodes carries TCP alone: an HTTP or a
// SOCKS4 proxy, SSH, Shadowsocks behind ShadowTLS, an outbound the user has
// limited to TCP. It is the last server that is handed the programs' traffic; the
// ones before it matter where that server is sent UDP as UDP.
func noUDP(nodes []*link.Node) bool {
	last := len(nodes) - 1
	n, asUDP := nodes[last], false
	switch {
	case n.Kind == link.KindHTTP:
		return true
	case n.Kind == link.KindSS:
		if n.SS != nil && link.IsShadowTLSPlugin(n.SS.PluginName) {
			return true
		}
		asUDP = true
	case n.Kind == link.KindSOCKS:
		asUDP = true
	case n.JSON != nil:
		ob := n.JSON.Outbound
		overTCP := link.JSONBool(ob["udp_over_tcp"])
		if m, _ := ob["udp_over_tcp"].(map[string]interface{}); link.JSONBool(m["enabled"]) {
			overTCP = true
		}
		switch n.JSON.Protocol {
		case "http", "ssh":
			return true
		case "naive":
			return !overTCP
		case "socks":
			if strings.HasPrefix(link.JSONStr(ob["version"]), "4") {
				return true
			}
			asUDP = !overTCP
		case "shadowsocks":
			asUDP = !overTCP
		}
		if n.JSON.Engine == "singbox" && onlyTCP(ob["network"]) {
			return true
		}
	}
	return asUDP && last > 0 && noUDP(nodes[:last])
}

// onlyTCP reads the "network" of a sing-box outbound: a word or a list of them.
func onlyTCP(network interface{}) bool {
	switch v := network.(type) {
	case string:
		return v == "tcp"
	case []interface{}:
		return len(v) > 0 && !slices.Contains(v, interface{}("udp"))
	}
	return false
}

// refusesQUIC reports whether the way out of nodes does not carry UDP to port
// 443: VLESS with the xtls-rprx-vision flow, where xray answers "XTLS rejected
// UDP/443 traffic". The xtls-rprx-vision-udp443 flow is the same one without that
// refusal, and is written by people who want QUIC to go through. sing-box refuses
// nothing with either.
func refusesQUIC(nodes []*link.Node) bool {
	n := nodes[len(nodes)-1]
	if lastEngine(nodes) == "singbox" {
		return false
	}
	flow := ""
	switch {
	case n.Vless != nil:
		flow = n.Vless.Flow
	case n.JSON != nil && n.JSON.Protocol == "vless":
		flow = jsonVlessFlow(n.JSON.Outbound)
	}
	return strings.TrimSpace(flow) == "xtls-rprx-vision"
}

// lastEngine is the engine that hands the programs' traffic to the last server.
func lastEngine(nodes []*link.Node) string {
	if len(nodes) > 1 {
		if halves, _ := SplitChain(nodes); len(halves) > 0 {
			return halves[len(halves)-1].Engine
		}
	}
	return EngineForNode(nodes[len(nodes)-1])
}

// jsonVlessFlow is the flow of a VLESS outbound written for xray, in the
// settings themselves or under "vnext".
func jsonVlessFlow(ob map[string]interface{}) string {
	set, _ := ob["settings"].(map[string]interface{})
	if f := link.JSONStr(set["flow"]); f != "" {
		return f
	}
	at := func(v interface{}) map[string]interface{} {
		if l, _ := v.([]interface{}); len(l) > 0 {
			m, _ := l[0].(map[string]interface{})
			return m
		}
		return nil
	}
	return link.JSONStr(at(at(set["vnext"])["users"])["flow"])
}

// refuseUncarried has a tunnel answer what the way out does not carry: ahead of
// every rule that sends something there, and at the end where the rest goes there.
// What goes out directly keeps its UDP, and what a list sends to the VPN gets the
// same answer as the rest.
//
// Answered every time: after fifty in half a minute sing-box would go silent, and
// the programs wait.
func refuseUncarried(route, what map[string]interface{}) {
	if what == nil {
		return
	}
	rules, _ := route["rules"].([]interface{})
	out := make([]interface{}, 0, 2*len(rules)+1)
	for _, raw := range rules {
		if r, _ := raw.(map[string]interface{}); r["outbound"] == "proxy" && carriesUDP(r["network"]) {
			conditions := maps.Clone(r)
			delete(conditions, "outbound")
			out = append(out, map[string]interface{}{
				"type": "logical", "mode": "and", "rules": []interface{}{what, conditions},
				"action": "reject", "no_drop": true,
			})
		}
		out = append(out, raw)
	}
	if route["final"] == "proxy" {
		rest := maps.Clone(what)
		rest["action"], rest["no_drop"] = "reject", true
		out = append(out, rest)
	}
	route["rules"] = out
}

// askWithoutUDP has the Remote DNS asked over TCP where nodes do not carry the
// UDP it would be asked by: the same server, HTTP/2 for HTTP/3.
func askWithoutUDP(dns map[string]interface{}, nodes []*link.Node) {
	refused := uncarriedUDP(nodes)
	if refused == nil {
		return
	}
	servers, _ := dns["servers"].([]interface{})
	for _, raw := range servers {
		m, _ := raw.(map[string]interface{})
		if m["detour"] != "proxy" {
			continue
		}
		over, port := "", 0
		switch m["type"] {
		case "h3":
			over, port = "https", 443
		case "quic":
			over, port = "tls", 853
		case "udp":
			over, port = "tcp", 53
		}
		if set, ok := m["server_port"].(int); ok {
			port = set
		}
		if over != "" && (refused["port"] == nil || refused["port"] == port) {
			m["type"] = over
		}
	}
}
