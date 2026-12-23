package core

import (
	"slices"
	"testing"

	"vair/internal/link"
)

// The Linux block lets out the addresses this list names. In hybrid TUN the
// tunnel's own configuration names our xray, never the server.
func TestTheBlockLetsTheServerOutInEveryTunnel(t *testing.T) {
	hybrid := func(n *link.Node) []string {
		return serverIPsToAllow(hybridTUNConfig(tunSession(), []*link.Node{n}, "tun-test", 1081), n.Dials())
	}
	if got := hybrid(&link.Node{Host: "192.168.77.5"}); !slices.Contains(got, "192.168.77.5") {
		t.Errorf("hybrid tunnel: %v does not name the server", got)
	}
	// A name is resolved before connecting; one that is left is not guessed at.
	if got := hybrid(&link.Node{Host: "vpn.example.com"}); slices.Contains(got, "vpn.example.com") {
		t.Errorf("a name reached the block's address list: %v", got)
	}
	pure := map[string]interface{}{"outbounds": []interface{}{map[string]interface{}{"server": "203.0.113.7"}}}
	if got := serverIPsToAllow(pure, []string{"203.0.113.7"}); !slices.Equal(got, []string{"203.0.113.7"}) {
		t.Errorf("sing-box's own tunnel: %v", got)
	}
}
