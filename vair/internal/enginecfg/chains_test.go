package enginecfg

import (
	"strings"
	"testing"
	"vair/internal/link"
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

// Mixing engines is refused with a sentence rather than a broken tunnel.
func TestChainRefusesWhatNoSingleEngineCarries(t *testing.T) {
	wg, err := link.ParseNode("wireguard://" + wgPriv + "@162.159.195.230:1843")
	if err != nil {
		t.Fatal(err)
	}
	_, reason := ChainEngine([]*link.Node{wg})
	if reason == "" {
		t.Error("a one-hop chain was accepted")
	}
}

// The port the two halves meet on takes the per-launch login on both sides,
// whatever the user set for their own proxy, and it is the only one the first
// half opens.
func TestTheHalvesOfAChainMeetBehindALogin(t *testing.T) {
	type m = map[string]interface{}
	for _, raws := range [][]string{{rawHy2, rawVless}, {rawVless, rawHy2}} {
		segs, why := SplitChain([]*link.Node{mustNode(t, raws[0]), mustNode(t, raws[1])})
		if why != "" {
			t.Fatal(why)
		}
		s := &Session{Hop: Login{"hop", "secret"}, SOCKSLogin: Login{"mine", "own"}}
		up, down := s.ChainUpstream(segs[0], 20000), s.ChainDownstream(segs[1], 20001, 20002, 20000)
		in, _ := up["inbounds"].([]interface{})
		if len(in) != 1 {
			t.Fatalf("%s: the first half listens on %s", segs[0].Engine, e26ToJSON(in))
		}
		var far m
		for _, o := range down["outbounds"].([]interface{}) {
			if ob := o.(m); ob["tag"] == upstreamTag {
				far = ob
			}
		}
		for side, text := range map[string]string{"the first half": e26ToJSON(in), "the second half": e26ToJSON(far)} {
			mine := strings.Contains(text, `"hop"`) && strings.Contains(text, `"secret"`)
			if segs[0].Engine == "xray" {
				mine = strings.Contains(text, hopID(s.Hop)) && strings.Contains(text, `"vless"`)
			}
			if !mine || strings.Contains(text, "mine") {
				t.Errorf("%s first: %s has the wrong login: %s", segs[0].Engine, side, text)
			}
		}
	}
}
