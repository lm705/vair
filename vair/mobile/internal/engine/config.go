package engine

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"

	"vair/internal/enginecfg"
	"vair/internal/link"
	"vair/mobile/internal/check"
	"vair/mobile/internal/leaks"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/settings"
)

// tunMTU is an ordinary network's. A phone has no jumbo frames to gain from,
// and xray takes a UDP packet of at most 8 KB in one piece.
const tunMTU = 1500

// Wish is what a connection is to be besides its server.
type Wish struct {
	settings.Settings        // with the defaults in their places (Full)
	Lists             string // the folder of the routing modes' lists

	// Name is one that the DNS of the tunnel answers for with leaks.Answer, so that
	// it can be told from another. Nobody else knows it: a site that did could tell
	// by it that the phone has Vair.
	Name string
}

// Tunnel is the one sing-box asks for by its configuration (enginecfg), known
// ahead of it, so that the traffic is held from the first moment and the engine
// joins the tunnel that is there.
func (w Wish) Tunnel() phone.Tun {
	t := phone.Tun{
		MTU:       tunMTU,
		Addresses: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		DNS:       []netip.Addr{netip.MustParseAddr("172.19.0.2")},
		Apps:      w.Outside(),
		Only:      w.Inside(),
	}
	if w.IPv6 == enginecfg.IPv6Direct {
		t.PastIPv6 = true
		return t
	}
	t.Addresses = append(t.Addresses, netip.MustParsePrefix(enginecfg.IPv6TunAddress))
	t.Routes = append(t.Routes, netip.MustParsePrefix("::/0"))
	t.DNS = append(t.DNS, netip.MustParseAddr("fdfe:dcba:9876::2"))
	return t
}

// session is what the desktop program takes from its settings. What a phone has
// no setting for is as it protects best.
func (w Wish) session(phoneHasIPv6 bool) *enginecfg.Session {
	return &enginecfg.Session{
		Options:        w.options(),
		Mode:           w.Mode,
		Countries:      w.Countries,
		Block:          w.Block,
		Direct:         w.Direct,
		Proxy:          w.Proxy,
		RuleSetDir:     w.Lists,
		AllowLAN:       !w.CloseLAN,
		CheckURL:       check.Pages[0],
		LeakProtection: true,
		FakeIP:         w.TunnelDNS == settings.AutoDNS,
		DirectDNS:      w.DirectDNS,
		TunnelIPv6:     w.IPv6 != enginecfg.IPv6Direct, // to refuse it, if not to carry it
		HostIPv6:       phoneHasIPv6,
		MTU:            tunMTU,
		Stack:          "gvisor",
	}
}

func (w Wish) options() enginecfg.Options {
	remote := w.TunnelDNS
	if remote == settings.AutoDNS {
		remote = enginecfg.DefaultRemoteDNS
	}
	return enginecfg.Options{
		Fingerprint: w.Fingerprint,
		Mux:         w.Mux,
		IPv6:        w.IPv6,
		RemoteDNS:   remote,
		XrayLog:     "warning",
		SingboxLog:  "warn",
	}
}

// configs are the engines' configurations for a server whose address is known:
// sing-box's, which has the tunnel, the routing and the DNS, and xray's when
// xray speaks the server's protocol (nil otherwise).
func configs(n *link.Node, w Wish, phoneHasIPv6 bool) (box, xray []byte, err error) {
	s, nodes := w.session(phoneHasIPv6), []*link.Node{n}
	var cfg map[string]interface{}
	if enginecfg.EngineForNode(n) == "xray" {
		x := s.XrayBehindTUN(nodes, 1, 1)
		cfg = s.HybridTUN(nodes, "tun0", 1)
		if x == nil || cfg == nil {
			return nil, nil, errors.New("xray does not carry this server")
		}
		// The two meet inside this process (xray_outbound.go), not on a local port.
		delete(x, "inbounds")
		// Its access log is a list of the sites visited.
		x["log"].(map[string]interface{})["access"] = "none"
		for i, o := range cfg["outbounds"].([]interface{}) {
			if o.(map[string]interface{})["tag"] == serverTag {
				cfg["outbounds"].([]interface{})[i] = map[string]interface{}{"type": xrayType, "tag": serverTag}
			}
		}
		quiet(x)
		if xray, err = json.Marshal(x); err != nil {
			return nil, nil, err
		}
	} else if cfg = s.SingboxTUN(nodes, "tun0"); cfg == nil {
		return nil, nil, errors.New("sing-box does not carry this server")
	}
	adapt(cfg, n, w)
	quiet(cfg)
	box, err = json.Marshal(cfg)
	return box, xray, err
}

// quiet has the engines send nothing over a connection that an app keeps and is silent
// on. xray would ask the server after every 45 seconds whether it is still there, and
// sing-box from the fifth minute on, over each of them, and the answers wake a phone
// that sleeps. Chrome does the same on a computer, and leaves it on Android for that
// reason. Whether the server is there is the keeper's to find out.
//
// The transports that carry many connections in one (xhttp, QUIC) ask on their own, and
// go on: they learn by it that the one is dead.
func quiet(cfg map[string]interface{}) {
	within := func(m map[string]interface{}, key string) map[string]interface{} {
		v, _ := m[key].(map[string]interface{})
		if v == nil {
			v = map[string]interface{}{}
			m[key] = v
		}
		return v
	}
	for _, o := range cfg["outbounds"].([]interface{}) {
		m := o.(map[string]interface{})
		switch {
		case m["protocol"] != nil: // xray's
			within(within(m, "streamSettings"), "sockopt")["tcpKeepAliveIdle"] = -1
		case m["type"] != xrayType:
			m["disable_tcp_keep_alive"] = true
		}
	}
}

// probeConfig is the configuration a test runs a server with, on the engine that
// speaks its protocol: the desktop program's own, without the port it listens on.
// The server is dialled as a connection with these settings would dial it.
func probeConfig(n *link.Node, w Wish) (config []byte, xray bool, err error) {
	o := w.options()
	xray = enginecfg.EngineForNode(n) == "xray"
	var cfg map[string]interface{}
	if xray {
		if cfg = o.XrayTest(n, 1); cfg != nil {
			cfg["log"] = map[string]interface{}{"loglevel": "none", "access": "none"}
		}
	} else {
		cfg = o.SingboxTest(n, 1)
	}
	if cfg == nil {
		return nil, xray, errors.New("no engine carries this server")
	}
	delete(cfg, "inbounds")
	if !xray {
		protected(cfg)
	}
	config, err = json.Marshal(cfg)
	return config, xray, err
}

// protected has sing-box ask for each socket of its own to be kept out of the
// tunnel (Protect). It does not ask for one that is tied to an address, which on
// a desktop is what keeps WireGuard's off the tunnel's interface.
func protected(cfg map[string]interface{}) {
	route, _ := cfg["route"].(map[string]interface{})
	if route == nil {
		route = map[string]interface{}{}
		cfg["route"] = route
	}
	route["auto_detect_interface"] = true
	for _, kind := range []string{"endpoints", "outbounds"} {
		out, _ := cfg[kind].([]interface{})
		for _, o := range out {
			m := o.(map[string]interface{})
			delete(m, "inet4_bind_address")
			delete(m, "inet6_bind_address")
		}
	}
}

// adapt takes out of a desktop configuration what a phone has no use for, and
// what would let something past the tunnel.
func adapt(cfg map[string]interface{}, n *link.Node, w Wish) {
	server := map[string]bool{}
	for _, a := range n.Dials() {
		server[a+"/32"], server[a+"/128"] = true, true
	}
	protected(cfg)
	route := cfg["route"].(map[string]interface{})
	// Refused right after the local network and not at the end: "directly" of a
	// country or of the user's list is no way out for it here.
	var refused []interface{}
	if w.IPv6 == enginecfg.IPv6Blocked {
		refused = []interface{}{map[string]interface{}{"ip_version": 6, "action": "reject"}}
		route["default_domain_resolver"].(map[string]interface{})["strategy"] = "ipv4_only"
	}
	var rules []interface{}
	for _, r := range route["rules"].([]interface{}) {
		m := r.(map[string]interface{})
		// The engines are programs of their own on a desktop, let past the
		// tunnel by their path. Here each of their sockets is (Protect).
		if m["process_name"] != nil || m["process_path_regex"] != nil {
			continue
		}
		// The server's address goes around a desktop's tunnel, for the sake of
		// the same programs. Here that would only let an app reach the server
		// from the phone's own address.
		if ips, ok := m["ip_cidr"].([]string); ok && m["outbound"] == "direct" && len(ips) > 0 && server[ips[0]] {
			continue
		}
		rules = append(rules, r)
		// A closed local network is refused, ahead of the user's lists and in
		// every mode. A desktop sends it to the server, where the mode does.
		if w.CloseLAN && isOwnAddresses(m) {
			rules = append(rules, map[string]interface{}{"ip_is_private": true, "action": "reject"})
			rules = append(rules, refused...)
		}
		if m["ip_is_private"] == true && m["outbound"] == "direct" {
			rules = append(rules, refused...)
		}
	}
	route["rules"] = rules
	if w.Share.On {
		w.withShare(cfg)
	}

	dns := cfg["dns"].(map[string]interface{})
	for _, d := range dns["servers"].([]interface{}) {
		// A desktop's session hands out a part of the placeholders, so that they
		// are not the last one's. Here the next engine goes on after the last
		// (Names), and the more of them there are, the later one is given again.
		if m := d.(map[string]interface{}); m["type"] == "fakeip" {
			m["inet4_range"] = enginecfg.IPv4FakeRange
			if m["inet6_range"] != nil {
				m["inet6_range"] = enginecfg.IPv6FakeRange
			}
		}
	}
	if w.Name != "" {
		only := func(rest map[string]interface{}) map[string]interface{} {
			rest["domain"], rest["action"] = []string{w.Name}, "predefined"
			return rest
		}
		dns["rules"] = append([]interface{}{
			only(map[string]interface{}{"query_type": []string{"A"}, "answer": []string{w.Name + ". 1 IN A " + leaks.Answer.String()}}),
			only(map[string]interface{}{"rcode": "NOERROR"}), // and has nothing else
		}, dns["rules"].([]interface{})...)
	}
	for _, r := range dns["rules"].([]interface{}) {
		m := r.(map[string]interface{})
		// The names FakeIP must not answer for (the clock, Windows' own probes)
		// are asked around the tunnel on a desktop. What they are for goes the
		// way of everything else here, so they do too.
		if names, ok := m["domain_suffix"].([]string); ok && slices.Contains(names, "wpad") {
			m["server"] = dns["final"]
		}
		// The names of a closed local network are nobody's to answer.
		if w.CloseLAN && m["server"] == "dns-local" {
			delete(m, "server")
			m["action"], m["rcode"] = "predefined", "NXDOMAIN"
		}
	}
}

// isOwnAddresses tells the rule that refuses the tunnel's own addresses. What
// comes before it, the names, is answered on one of them.
func isOwnAddresses(rule map[string]interface{}) bool {
	ips, ok := rule["ip_cidr"].([]string)
	return ok && rule["action"] == "reject" && slices.Contains(ips, "172.19.0.1/32")
}
