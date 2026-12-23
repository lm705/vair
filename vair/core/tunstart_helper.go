package core

import (
	"encoding/json"
	"fmt"
	"net"

	"vair/helper/api"

	"vair/internal/tunclient"
)

// A tunnel whose engine runs in the privileged helper (openTunnel): always on
// Linux, and on Windows whenever the helper service is installed.

// startTUNInHelper hands a validated configuration over and returns a handle
// teardown can stop. block is whether the kill-switch's block goes up with the
// tunnel: the switch.
//
// Failures come back as errors rather than as a crashed child to inspect: the
// helper validates before it starts anything and answers with the reason, which
// is a better diagnostic than the last three lines of somebody's stderr.
func startTUNInHelper(cfg map[string]interface{}, block bool) (tunStopper, error) {
	h, err := tunclient.Dial()
	if err != nil {
		return nil, err
	}
	// Before the config, because it rewrites the paths inside it: the engine
	// must be handed a document that already points at the files the helper
	// holds. Staging is per connection — the helper drops a session's files when
	// the session ends, so this is not a cache that can go stale.
	tunclient.ResolveRuleSets(cfg, h.PutRuleSet, packagedRuleSet)

	raw, err := json.Marshal(cfg)
	if err != nil {
		h.Close()
		return nil, fmt.Errorf("serialise config: %w", err)
	}
	st, err := h.StartTUN(raw, block, allowLANTraffic(), helperIPv6Around(), serverIPsFromConfig(cfg))
	if err != nil {
		h.Close()
		return nil, err
	}
	vlog("info", "tunnel up on %s (pid %d, run by the helper)", st.Iface, st.PID)
	return h, nil
}

// tunnelLost is called when the helper reports the tunnel gone without us
// asking. It brings the app's state in line with reality — and, because a
// hybrid session still has our own xray child and its forwarder running, it
// goes through the normal teardown rather than only rewriting the status.
//
// h is the connection that brought the news: it speaks about its own tunnel, and
// by the time the message is read another may be up.
func tunnelLost(h *tunclient.Client, reason string) {
	connectionLost(reason, func(cm *connManager) bool { return cm.tunRemote == tunStopper(h) })
}

// serverIPsFromConfig collects the addresses the engine will dial, for the
// kill-switch allow-list.
//
// Read out of the configuration rather than passed alongside it, so the two can
// never disagree: what the block permits is exactly what the engine was told to
// connect to. The app resolves a server's name before connecting (see
// preResolveHost), so these are addresses by the time they get here; anything
// that is still a name is skipped rather than guessed at, and the cgroup rule
// in the helper is what covers that case.
func serverIPsFromConfig(cfg map[string]interface{}) []string {
	var out []string
	seen := map[string]bool{}
	add := func(v interface{}) {
		s, _ := v.(string)
		if s == "" || seen[s] || net.ParseIP(s) == nil {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, key := range []string{"outbounds", "endpoints"} {
		list, _ := cfg[key].([]interface{})
		for _, o := range list {
			m, _ := o.(map[string]interface{})
			add(m["server"])
			// A WireGuard endpoint carries its address under a different name,
			// and a chain's hops are outbounds of their own — all of them are
			// dialled, so all of them are allowed.
			if peers, ok := m["peers"].([]interface{}); ok {
				for _, p := range peers {
					pm, _ := p.(map[string]interface{})
					add(pm["address"])
				}
			}
		}
	}
	if len(out) > api.MaxServerIPs {
		out = out[:api.MaxServerIPs]
	}
	return out
}
