package core

import (
	"encoding/json"
	"testing"

	"vair/internal/link"
)

func mustNode(t *testing.T, raw string) *link.Node {
	t.Helper()
	n, err := link.ParseNode(raw)
	if err != nil {
		t.Fatalf("parse %.20s: %v", raw, err)
	}
	return n
}

const (
	rawVless = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&pbk=iWiQ0JyYhl_yzWSbIh4L4wOiiXBOhNVMhWmgtDvF1jo&sid=6e3e0d3abe3e78a4&sni=example.com&fp=chrome&type=tcp#V"
	rawHy2   = "hysteria2://secret@5.6.7.8:443?sni=example.org#H"
	rawWG    = "wireguard://" + wgPriv + "@162.159.195.230:1843#W"
)

// Each hop goes to the engine that can dial it, and hops that share an engine
// stay together — one boundary at most, because one boundary is one bridge.
func TestChainSplitsByWhatEachEngineCanDial(t *testing.T) {
	for _, tc := range []struct {
		name  string
		raws  []string
		want  []string // engine per segment
		wrong string   // non-empty: expect a refusal mentioning this
	}{
		{name: "hysteria2 then vless", raws: []string{rawHy2, rawVless}, want: []string{"singbox", "xray"}},
		{name: "vless then wireguard", raws: []string{rawVless, rawWG}, want: []string{"xray", "singbox"}},
		{name: "all xray stays one", raws: []string{rawVless, rawVless}, want: []string{"xray"}},
		{name: "all singbox stays one", raws: []string{rawHy2, rawWG}, want: []string{"singbox"}},
		{name: "two boundaries refused", raws: []string{rawVless, rawHy2, rawVless}, wrong: "more than once"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var nodes []*link.Node
			for _, r := range tc.raws {
				nodes = append(nodes, mustNode(t, r))
			}
			segs, reason := SplitChain(nodes)
			if tc.wrong != "" {
				if reason == "" {
					t.Fatal("accepted a chain that needs three processes")
				}
				return
			}
			if reason != "" {
				t.Fatalf("refused: %s", reason)
			}
			if len(segs) != len(tc.want) {
				t.Fatalf("%d segment(s), want %d", len(segs), len(tc.want))
			}
			for i, w := range tc.want {
				if segs[i].Engine != w {
					t.Errorf("segment %d on %s, want %s", i, segs[i].Engine, w)
				}
			}
		})
	}
}

// The bridge: the upstream half listens on the port, the downstream half's
// entry hop dials through it. Getting either side backwards produces a chain
// that connects and goes nowhere.
func TestSplitChainHalvesAreJoined(t *testing.T) {
	segs, reason := SplitChain([]*link.Node{mustNode(t, rawHy2), mustNode(t, rawVless)})
	if reason != "" {
		t.Fatal(reason)
	}
	const bridge = 10971
	up := proxySession("xray").ChainUpstream(segs[0], bridge)
	down := proxySession("xray").ChainDownstream(segs[1], 10972, 10973, bridge)
	if up == nil || down == nil {
		t.Fatal("a half did not build")
	}

	// Upstream: a SOCKS server on the bridge port, and nothing else listening.
	ins, _ := up["inbounds"].([]interface{})
	if len(ins) != 1 {
		t.Fatalf("upstream inbounds = %v, want just the bridge", up["inbounds"])
	}
	if in := ins[0].(map[string]interface{}); in["listen_port"] != bridge {
		t.Errorf("upstream listens on %v, want %d", in["listen_port"], bridge)
	}

	// Downstream: the entry hop dials through the bridge.
	var viaBridge, hasUpstream bool
	for _, raw := range down["outbounds"].([]interface{}) {
		ob := raw.(map[string]interface{})
		if ob["tag"] == "proxy" {
			ss, _ := ob["streamSettings"].(map[string]interface{})
			sockopt, _ := ss["sockopt"].(map[string]interface{})
			viaBridge = sockopt != nil && sockopt["dialerProxy"] == upstreamTag
		}
		if ob["tag"] == upstreamTag {
			set := ob["settings"].(map[string]interface{})
			srv := set["servers"].([]interface{})[0].(map[string]interface{})
			hasUpstream = srv["port"] == bridge
		}
	}
	if !viaBridge {
		t.Error("the exit hop does not dial through the first half")
	}
	if !hasUpstream {
		t.Errorf("no upstream outbound pointing at 127.0.0.1:%d", bridge)
	}
	if _, err := json.Marshal(down); err != nil {
		t.Fatal(err)
	}
}

// The half of a split chain that carries the next hop sends it through its own
// hops whatever the user's routing says: in "only selected" mode, where
// everything not listed goes direct, and with a direct rule naming the next
// hop's server, its connection still goes to "proxy". ("Only selected" needs no
// rule-set, so the test downloads nothing.)
func TestTheUpstreamHalfIgnoresTheUsersRouting(t *testing.T) {
	// The builders refresh the rule-sets a mode names, into wherever binDir
	// points — the source tree in a test unless sent somewhere disposable.
	SetBinDir(t.TempDir())
	t.Cleanup(func() { SetBinDir("") })
	settingsMu.Lock()
	saved := appSettings
	appSettings.RoutingMode = "only_selected"
	appSettings.DirectDomains = []string{"1.2.3.4", "example.org"}
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
	})
	for _, tc := range []struct {
		name string
		raws []string
	}{
		{"singbox upstream", []string{rawHy2, rawVless}},
		{"xray upstream", []string{rawVless, rawWG}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var nodes []*link.Node
			for _, r := range tc.raws {
				nodes = append(nodes, mustNode(t, r))
			}
			segs, why := SplitChain(nodes)
			if why != "" {
				t.Fatal(why)
			}
			cfg := proxySession("xray").ChainUpstream(segs[0], 20000)
			b, _ := json.Marshal(cfg)
			switch segs[0].Engine {
			case "singbox":
				route, _ := cfg["route"].(map[string]interface{})
				if route["final"] != "proxy" || route["rules"] != nil || route["rule_set"] != nil {
					t.Fatalf("route %v", route)
				}
			case "xray":
				routing, _ := cfg["routing"].(map[string]interface{})
				rules, _ := routing["rules"].([]interface{})
				if len(rules) != 1 {
					t.Fatalf("routing %s", b)
				}
				if r, _ := rules[0].(map[string]interface{}); r["outboundTag"] != "proxy" {
					t.Fatalf("rule %v", r)
				}
			}
		})
	}
}
