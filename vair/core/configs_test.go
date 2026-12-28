package core

import (
	"testing"

	"vair/internal/link"

	"vair/internal/enginecfg"
)

// The tests here set the settings and look at the configuration that comes out.
// These take the pieces they look at out of whole configurations, built the way
// a connection builds them: from a snapshot of the settings as they are now.

// configNode is a server for the tests that look at the routing or the DNS and
// not at the server.
func configNode(engine string) *link.Node {
	raw := "vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?type=tcp&security=tls&sni=example.com"
	if engine == "singbox" {
		raw = "hysteria2://pw@192.0.2.1:443?sni=example.com"
	}
	n, err := link.ParseNode(raw)
	if err != nil {
		panic(err)
	}
	return n
}

func buildXrayConfigForNode(n *link.Node, httpPort, socksPort int) map[string]interface{} {
	return buildXrayChainConfig([]*link.Node{n}, httpPort, socksPort)
}

func buildXrayChainConfig(ns []*link.Node, httpPort, socksPort int) map[string]interface{} {
	if socksPort <= 0 {
		return dialOptions().XrayTest(ns[0], httpPort)
	}
	return proxySession("xray").Xray(ns, httpPort, socksPort)
}

func buildSingboxTestConfig(n *link.Node, httpPort int) map[string]interface{} {
	return dialOptions().SingboxTest(n, httpPort)
}

func buildSingboxProxyConfig(n *link.Node, httpPort, socksPort int) map[string]interface{} {
	return buildSingboxChainProxyConfig([]*link.Node{n}, httpPort, socksPort)
}

func buildSingboxChainProxyConfig(ns []*link.Node, httpPort, socksPort int) map[string]interface{} {
	return proxySession("singbox").SingboxProxy(ns, httpPort, socksPort)
}

// buildBehindTUNConfig is the sing-box that has the server in a TUN session.
func buildBehindTUNConfig(n *link.Node) map[string]interface{} {
	return tunSession().BehindTUN("singbox", []*link.Node{n}, 18888, 18889)
}

// buildTUNConfig is the tunnel in front of it, or of an xray.
func buildTUNConfig(iface string, nodes ...*link.Node) map[string]interface{} {
	return hybridTUNConfig(tunSession(), nodes, iface, 10818)
}

func buildHybridTUNConfig(iface, serverIP string, socksPort int) map[string]interface{} {
	return hybridTUNConfig(tunSession(), []*link.Node{{Host: serverIP}}, iface, socksPort)
}

// singboxRoute is the "route" of a proxy session or of a tunnel.
func singboxRoute(tun bool) map[string]interface{} {
	n := configNode("singbox")
	cfg := map[string]interface{}(nil)
	if tun {
		cfg = buildTUNConfig("tun-test", n)
	} else {
		cfg = buildSingboxProxyConfig(n, 10001, 10002)
	}
	return cfg["route"].(map[string]interface{})
}

func singboxRoutingRules(tun bool) []interface{} {
	return singboxRoute(tun)["rules"].([]interface{})
}

func xrayRoutingForProxy() map[string]interface{} {
	return buildXrayConfigForNode(configNode("xray"), 10001, 10002)["routing"].(map[string]interface{})
}

// xrayDNSForProxy is the "dns" of a proxy session's xray, nil without one.
func xrayDNSForProxy() map[string]interface{} {
	dns, _ := buildXrayConfigForNode(configNode("xray"), 10001, 10002)["dns"].(map[string]interface{})
	return dns
}

// buildDNSBlock is a tunnel's "dns" with leak protection and FakeIP as said,
// whatever the settings say about them.
func buildDNSBlock(leakProtect, fakeIP bool) map[string]interface{} {
	s := tunSession()
	s.LeakProtection, s.FakeIP = leakProtect, fakeIP
	return s.HybridTUN([]*link.Node{configNode("singbox")}, "tun-test", 10818)["dns"].(map[string]interface{})
}

// listOnlyDNS is a tunnel's "dns" in the mode where only the user's own lists
// go through the VPN.
func listOnlyDNS() map[string]interface{} {
	s := tunSession()
	s.Mode = "only_selected"
	return s.HybridTUN([]*link.Node{configNode("singbox")}, "tun-test", 10818)["dns"].(map[string]interface{})
}

// lanProxyInbounds are the listeners a tunnel shares with the local network.
func lanProxyInbounds() []interface{} {
	in := buildTUNConfig("tun-test", configNode("singbox"))["inbounds"].([]interface{})
	if len(in) == 1 {
		return nil
	}
	return in[1:]
}

// xrayOutboundForNode and singboxOutboundForNode are a server's own outbound,
// nil when the engine has none for it; singboxEndpointForNode the same for one
// that is an interface.
func xrayOutboundForNode(n *link.Node) map[string]interface{} {
	return taggedProxy(dialOptions().XrayTest(n, 10001), "outbounds")
}

func singboxOutboundForNode(n *link.Node) map[string]interface{} {
	return taggedProxy(buildSingboxTestConfig(n, 10001), "outbounds")
}

func singboxEndpointForNode(n *link.Node) map[string]interface{} {
	return taggedProxy(buildSingboxTestConfig(n, 10001), "endpoints")
}

func taggedProxy(cfg map[string]interface{}, list string) map[string]interface{} {
	outs, _ := cfg[list].([]interface{})
	for _, o := range outs {
		if m, _ := o.(map[string]interface{}); m != nil && m["tag"] == "proxy" {
			return m
		}
	}
	return nil
}

// checkRules are the rules that keep the tunnel check on the VPN: sing-box's,
// xray's and the one for its name, each nil when there is none. Taken with
// nothing else going through the VPN by rule.
func checkRules(t *testing.T) (route, xray, dns map[string]interface{}) {
	t.Helper()
	bare := func(s *enginecfg.Session) *enginecfg.Session {
		s.Mode, s.Proxy, s.Direct, s.Block, s.JSON, s.BypassSites = "proxy_all", nil, nil, nil, false, nil
		s.LeakProtection, s.FakeIP = true, false
		return s
	}
	first := func(rules interface{}, key, want string) map[string]interface{} {
		for _, r := range rules.([]interface{}) {
			m := r.(map[string]interface{})
			if m[key] == want && (m["domain"] != nil || m["ip"] != nil || m["ip_cidr"] != nil) {
				return m
			}
		}
		return nil
	}
	sb := bare(tunSession()).HybridTUN([]*link.Node{configNode("singbox")}, "tun-test", 10818)
	x := bare(proxySession("xray")).Xray([]*link.Node{configNode("xray")}, 10001, 10002)
	return first(sb["route"].(map[string]interface{})["rules"], "outbound", "proxy"),
		first(x["routing"].(map[string]interface{})["rules"], "outboundTag", "proxy"),
		first(sb["dns"].(map[string]interface{})["rules"], "server", "dns-remote")
}
