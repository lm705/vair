package core

import (
	"encoding/json"
	"testing"

	"vair/internal/link"
)

// A key from the WireGuard test vectors: valid base64, 32 bytes, and not
// anybody's real key.
const (
	wgPriv = "aFq3ZBhTDbMwEQOgKdN0N6dxpjBFVCVKMwJVJvHhVGM="
	wgPub  = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
)

// The generated endpoint has to be the shape sing-box reads, and the tag has to
// be the one the routing rules already name — otherwise the tunnel builds and
// nothing is routed into it.
func TestWireGuardEndpointShape(t *testing.T) {
	n, err := link.ParseNode("wireguard://" + wgPriv + "@1.2.3.4:51820?publickey=" + wgPub +
		"&address=10.0.0.2/32&reserved=9,8,7")
	if err != nil {
		t.Fatal(err)
	}
	ep := singboxEndpointForNode(n)
	if ep == nil {
		t.Fatal("no endpoint generated")
	}
	if ep["type"] != "wireguard" || ep["tag"] != "proxy" {
		t.Errorf("type/tag = %v/%v, want wireguard/proxy", ep["type"], ep["tag"])
	}
	peers, _ := ep["peers"].([]interface{})
	if len(peers) != 1 {
		t.Fatalf("peers = %v", ep["peers"])
	}
	peer := peers[0].(map[string]interface{})
	if peer["public_key"] != wgPub || peer["port"] != 51820 {
		t.Errorf("peer = %v", peer)
	}
	// The bind that Windows needs spelled out: without it the tunnel comes up and
	// the handshake never leaves on a machine whose default adapter has IPv6 off.
	if ep["inet4_bind_address"] != "0.0.0.0" || ep["inet6_bind_address"] != "::" {
		t.Errorf("bind addresses = %v / %v", ep["inet4_bind_address"], ep["inet6_bind_address"])
	}
	if r, ok := peer["reserved"].([]int); !ok || len(r) != 3 {
		t.Errorf("reserved = %v — WARP accepts the handshake without it and then drops everything", peer["reserved"])
	}
	// Every other protocol here produces an outbound; this one must not, or the
	// egress would be declared twice under the same tag.
	if out := singboxOutboundForNode(n); out != nil {
		t.Error("a WireGuard node must not also produce an outbound")
	}
}

// The whole config, not just the piece: a builder that puts the endpoint in the
// wrong place produces valid JSON that the engine refuses at startup.
func TestWireGuardConfigsAreWellFormed(t *testing.T) {
	n, err := link.ParseNode("wireguard://" + wgPriv + "@1.2.3.4:51820?publickey=" + wgPub + "&address=10.0.0.2/32")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cfg  map[string]interface{}
	}{
		{"test", buildSingboxTestConfig(n, 10999)},
		{"proxy", buildSingboxProxyConfig(n, 10819, 10818)},
		{"tun", buildSingboxTUNConfig(n, "vair0")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cfg == nil {
				t.Fatal("builder returned nothing for a supported protocol")
			}
			eps, _ := tc.cfg["endpoints"].([]interface{})
			if len(eps) != 1 {
				t.Fatalf("endpoints = %v", tc.cfg["endpoints"])
			}
			for _, o := range tc.cfg["outbounds"].([]interface{}) {
				if o.(map[string]interface{})["tag"] == "proxy" {
					t.Error("the proxy tag is on an outbound as well as on the endpoint")
				}
			}
			if _, err := json.Marshal(tc.cfg); err != nil {
				t.Fatalf("marshal: %v", err)
			}
		})
	}
}

// A chain that ends in WireGuard: xray cannot link an interface with a dialer,
// so the whole chain has to be sing-box, and the hops are joined by detour in
// the opposite direction from xray's.
func TestWireGuardChainIsBuiltForSingbox(t *testing.T) {
	entry, err := link.ParseNode("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=tcp#Entry")
	if err != nil {
		t.Fatal(err)
	}
	exit, err := link.ParseNode("wireguard://" + wgPriv + "@162.159.195.230:1843#WARP")
	if err != nil {
		t.Fatal(err)
	}
	nodes := []*link.Node{entry, exit}

	if eng, reason := chainEngine(nodes); eng != "singbox" || reason != "" {
		t.Fatalf("engine = %q (%s), want singbox", eng, reason)
	}
	cfg := buildSingboxChainProxyConfig(nodes, 10819, 10818)
	if cfg == nil {
		t.Fatal("no config built")
	}
	eps := cfg["endpoints"].([]interface{})
	if len(eps) != 1 {
		t.Fatalf("endpoints = %v", cfg["endpoints"])
	}
	ep := eps[0].(map[string]interface{})
	// The exit is what the routing rules send traffic to, and it reaches its own
	// server through the entry hop.
	if ep["tag"] != "proxy" || ep["detour"] != "hop0" {
		t.Errorf("exit tag/detour = %v/%v, want proxy/hop0", ep["tag"], ep["detour"])
	}
	var found bool
	for _, o := range cfg["outbounds"].([]interface{}) {
		m := o.(map[string]interface{})
		if m["tag"] == "hop0" {
			found = true
			if _, has := m["detour"]; has {
				t.Error("the entry hop dials through something — it is what the machine dials directly")
			}
		}
	}
	if !found {
		t.Error("the entry hop is missing from the outbounds")
	}
	if _, err := json.Marshal(cfg); err != nil {
		t.Fatal(err)
	}
}

// Mixing engines is refused with a sentence rather than a broken tunnel.
func TestChainRefusesWhatNoSingleEngineCarries(t *testing.T) {
	wg, err := link.ParseNode("wireguard://" + wgPriv + "@162.159.195.230:1843")
	if err != nil {
		t.Fatal(err)
	}
	_, reason := chainEngine([]*link.Node{wg})
	if reason == "" {
		t.Error("a one-hop chain was accepted")
	}
}

// The combinations the engine choice makes possible now. Before, a chain had to
// be all-xray, so every one of these was refused.
func TestChainCombinationsThatSingboxCarries(t *testing.T) {
	mk := func(t *testing.T, raw string) *link.Node {
		t.Helper()
		n, err := link.ParseNode(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw[:12], err)
		}
		return n
	}
	vless := func(t *testing.T) *link.Node {
		return mk(t, "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=tcp#V")
	}
	hy2 := func(t *testing.T) *link.Node { return mk(t, "hysteria2://pass@5.6.7.8:443?sni=example.com#H") }
	wg := func(t *testing.T) *link.Node { return mk(t, "wireguard://"+wgPriv+"@162.159.195.230:1843#W") }

	for _, tc := range []struct {
		name  string
		nodes []*link.Node
		want  string
	}{
		{"vless → hysteria2", []*link.Node{vless(t), hy2(t)}, "singbox"},
		{"vless → wireguard", []*link.Node{vless(t), wg(t)}, "singbox"},
		{"wireguard → vless", []*link.Node{wg(t), vless(t)}, "singbox"},
		{"wireguard → wireguard", []*link.Node{wg(t), wg(t)}, "singbox"},
		{"vless → vless", []*link.Node{vless(t), vless(t)}, "xray"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, reason := chainEngine(tc.nodes)
			if eng != tc.want {
				t.Fatalf("engine = %q (%s), want %q", eng, reason, tc.want)
			}
			if eng != "singbox" {
				return
			}
			cfg := buildSingboxChainProxyConfig(tc.nodes, 10819, 10818)
			if cfg == nil {
				t.Fatal("no config built")
			}
			// Whatever the mix, exactly one egress is tagged "proxy" (the exit the
			// routing rules name) and exactly one hop has no detour (the entry).
			proxies, noDetour := 0, 0
			all := append([]interface{}{}, cfg["outbounds"].([]interface{})...)
			if eps, ok := cfg["endpoints"].([]interface{}); ok {
				all = append(all, eps...)
			}
			for _, e := range all {
				m := e.(map[string]interface{})
				if m["type"] == "direct" {
					continue
				}
				if m["tag"] == "proxy" {
					proxies++
				}
				if _, has := m["detour"]; !has {
					noDetour++
				}
			}
			if proxies != 1 || noDetour != 1 {
				t.Errorf("exits=%d entries=%d, want 1 and 1", proxies, noDetour)
			}
		})
	}
}
