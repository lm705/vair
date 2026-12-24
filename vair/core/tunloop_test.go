package core

import (
	"strings"
	"testing"
)

// The tunnel's own addresses are a dead end by construction: whatever outbound
// is chosen for a packet addressed there, the destination is this interface, so
// it comes back in. Windows hands the peer address to applications as the
// gateway, so a program asking its router a question spins the loop up on its
// own.
func TestTheTunnelsOwnAddressesAreRefused(t *testing.T) {
	rules := singboxRoutingRules(true)
	idx := func(pred func(map[string]interface{}) bool) int {
		for i, raw := range rules {
			if m, ok := raw.(map[string]interface{}); ok && pred(m) {
				return i
			}
		}
		return -1
	}

	var refused []string
	reject := idx(func(m map[string]interface{}) bool {
		cidrs, _ := m["ip_cidr"].([]string)
		if m["action"] != "reject" || len(cidrs) == 0 || !strings.HasPrefix(cidrs[0], "172.19.0.") {
			return false
		}
		refused = cidrs
		return true
	})
	if reject < 0 {
		t.Fatal("nothing refuses traffic addressed to the tunnel's own addresses")
	}
	// One address at a time, never the prefix: sing-tun gives that same peer
	// address to systemd-resolved on Linux, so a /30 here takes system DNS with
	// it. Both families, interface and gateway.
	for _, want := range []string{"172.19.0.1/32", "172.19.0.2/32", "fdfe:dcba:9876::1/128", "fdfe:dcba:9876::2/128"} {
		found := false
		for _, got := range refused {
			found = found || got == want
		}
		if !found {
			t.Errorf("refused = %v, missing %s", refused, want)
		}
	}
	for _, got := range refused {
		if !strings.HasSuffix(got, "/32") && !strings.HasSuffix(got, "/128") {
			t.Errorf("refused %q — a prefix, not a single address", got)
		}
	}

	dns := idx(func(m map[string]interface{}) bool { return m["action"] == "hijack-dns" })
	if dns >= 0 && dns > reject {
		t.Error("the refusal comes before the DNS hijack, which answers on this interface")
	}
	private := idx(func(m map[string]interface{}) bool { return m["ip_is_private"] == true })
	if private >= 0 && private < reject {
		t.Error("the private-address rule still gets the packet first — that is what sent it back round")
	}
	procs := idx(func(m map[string]interface{}) bool {
		_, byName := m["process_name"]
		_, byPath := m["process_path_regex"]
		return byName || byPath
	})
	if procs >= 0 && procs < reject {
		t.Error("the engine carve-out gets it first, so the engine's own re-dial keeps the loop alive")
	}
}
