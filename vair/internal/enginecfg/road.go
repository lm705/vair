package enginecfg

import (
	"maps"

	"vair/internal/link"
)

// The last server of a chain, and the road to it.
//
// A site knows a connection by the address it comes from: the last server's. A
// server that knows its client by keys, and not by the address the packets come
// from, notices no more of another road to it than that they come from elsewhere.
// So with such a server at the end the ones before it can be replaced under the
// connections that are open. For that it has an engine of its own, whose packets
// go to a port of Vair's (core, road.go), and what is behind that port can change.

// Roams reports whether a server goes on with a client whose packets begin to
// come from another address: WireGuard, Hysteria, Hysteria2 and TUIC.
func Roams(n *link.Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind {
	case link.KindWireGuard, link.KindHysteria, link.KindHysteria2, link.KindTUIC:
		return true
	case link.KindJSON:
		switch n.JSON.Protocol {
		case "hysteria", "hysteria2", "tuic":
			return n.JSON.Engine == "singbox"
		}
	}
	return false
}

// CarriesUDP reports whether the way over nodes carries UDP, which such a server is
// spoken to by.
func CarriesUDP(nodes []*link.Node) bool { return !noUDP(nodes) }

// RoadEngine is the engine that has the road over nodes: everything it is sent
// goes out over them, UDP to any port. It listens for the login of the hop.
func (s *Session) RoadEngine(engine string, nodes []*link.Node, httpPort, socksPort int) map[string]interface{} {
	return toItsAddress(s.BehindTUN(engine, letQUICThrough(nodes), httpPort, socksPort))
}

// RoadEngines is RoadEngine for a road that takes both engines.
func (s *Session) RoadEngines(up, down ChainSegment, httpPort, socksPort, bridge int) (upstream, downstream map[string]interface{}) {
	down.Nodes = letQUICThrough(down.Nodes)
	upstream, downstream = s.ChainBehindTUN(up, down, httpPort, socksPort, bridge)
	return upstream, toItsAddress(downstream)
}

// toItsAddress has an engine send every packet to the address it is for. The name in
// the server's handshake would take its place, and is often not the server's
// (ChainUpstream).
func toItsAddress(cfg map[string]interface{}) map[string]interface{} {
	in, _ := cfg["inbounds"].([]interface{})
	for _, raw := range in {
		delete(raw.(map[string]interface{}), "sniffing")
	}
	return cfg
}

// letQUICThrough takes away the refusal of UDP to port 443 that goes with
// xtls-rprx-vision (refusesQUIC): most servers of these kinds are at that port. It
// is the client's own, the server is told of the same flow.
func letQUICThrough(nodes []*link.Node) []*link.Node {
	if !refusesQUIC(nodes) {
		return nodes
	}
	const through = "xtls-rprx-vision-udp443"
	last := *nodes[len(nodes)-1]
	if last.Vless != nil {
		v := *last.Vless
		v.Flow = through
		last.Vless = &v
	} else {
		j := *last.JSON
		j.Outbound = withVlessFlow(j.Outbound, through)
		last.JSON = &j
	}
	return append(nodes[:len(nodes)-1:len(nodes)-1], &last)
}

// withVlessFlow is a VLESS outbound written for xray with another flow, wherever it
// is written there (jsonVlessFlow).
func withVlessFlow(ob map[string]interface{}, flow string) map[string]interface{} {
	ob = maps.Clone(ob)
	set, _ := ob["settings"].(map[string]interface{})
	set = maps.Clone(set)
	ob["settings"] = set
	if link.JSONStr(set["flow"]) != "" {
		set["flow"] = flow
		return ob
	}
	in := func(at map[string]interface{}, list string) map[string]interface{} {
		l, _ := at[list].([]interface{})
		first, _ := l[0].(map[string]interface{})
		first = maps.Clone(first)
		at[list] = append([]interface{}{first}, l[1:]...)
		return first
	}
	in(in(set, "vnext"), "users")["flow"] = flow
	return ob
}

// ExitProxy is the engine of the last server in a proxy session, with the user's
// routing. It reaches the server over roadPort.
func (s *Session) ExitProxy(n *link.Node, httpPort, socksPort, roadPort int) map[string]interface{} {
	nodes := []*link.Node{n}
	if EngineForNode(n) == "singbox" {
		return overRoad(s.SingboxProxy(nodes, httpPort, socksPort), roadPort, s.Hop)
	}
	return overRoad(s.Xray(nodes, httpPort, socksPort), roadPort, s.Hop)
}

// ExitBehindTUN is the same behind HybridTUN's tunnel.
func (s *Session) ExitBehindTUN(n *link.Node, httpPort, socksPort, roadPort int) map[string]interface{} {
	return overRoad(s.BehindTUN(EngineForNode(n), []*link.Node{n}, httpPort, socksPort), roadPort, s.Hop)
}

// overRoad has the one server of cfg reached through the SOCKS port of the road.
func overRoad(cfg map[string]interface{}, port int, login Login) map[string]interface{} {
	if cfg == nil {
		return nil
	}
	outs, _ := cfg["outbounds"].([]interface{})
	eps, _ := cfg["endpoints"].([]interface{})
	for _, raw := range append(outs[:len(outs):len(outs)], eps...) {
		out, _ := raw.(map[string]interface{})
		if out["tag"] != "proxy" {
			continue
		}
		if out["type"] == nil { // xray's
			return withXrayUpstream(cfg, ChainSegment{Nodes: make([]*link.Node, 1)}, port, login)
		}
		out["detour"] = upstreamTag
		cfg["outbounds"] = append(outs, map[string]interface{}{
			"type": "socks", "tag": upstreamTag, "version": "5",
			"server": "127.0.0.1", "server_port": port,
			"username": login.User, "password": login.Pass,
		})
		return cfg
	}
	return nil
}
