package core

import (
	"encoding/json"
	"fmt"
	"net"

	"vair/helper/api"

	"vair/internal/enginecfg"
	"vair/internal/tunclient"
)

// A tunnel whose engine runs in the privileged helper (openTunnel): always on
// Linux, and on Windows whenever the helper service is installed.

// startTUNInHelper hands a validated configuration over and returns a handle
// teardown can stop. block is whether the kill-switch's block goes up with the
// tunnel: the switch. dials are the addresses the connection to the server goes to.
// What is not up of the blocks asked for is noted in facts.
//
// Failures come back as errors rather than as a crashed child to inspect: the
// helper validates before it starts anything and answers with the reason, which
// is a better diagnostic than the last three lines of somebody's stderr.
func startTUNInHelper(cfg map[string]interface{}, block bool, dials []string, facts *sessionFacts) (*tunclient.Client, error) {
	h, err := tunclient.Dial()
	if err != nil {
		return nil, err
	}
	// Before the config, because it rewrites the paths inside it: the engine
	// must be handed a document that already points at the files the helper
	// holds. Staging is per connection — the helper drops a session's files when
	// the session ends, so this is not a cache that can go stale.
	named := enginecfg.HasServerFiles(cfg)
	tunclient.ResolveRuleSets(cfg, h.PutRuleSet, packagedRuleSet)
	if named && !enginecfg.HasServerFiles(cfg) {
		h.Close()
		return nil, errServerFiles
	}

	raw, err := json.Marshal(cfg)
	if err != nil {
		h.Close()
		return nil, fmt.Errorf("serialise config: %w", err)
	}
	st, err := h.StartTUN(raw, tunnelBlocks(block), serverIPsToAllow(cfg, dials))
	if err != nil {
		h.Close()
		return nil, err
	}
	facts.gaps = gapsWith(gapsWith(facts.gaps, gapKillSwitch, st.BlockError), gapIPv6, st.IPv6Error)
	vlog("info", "tunnel up on %s (pid %d, run by the helper)", st.Iface, st.PID)
	return h, nil
}

// tunnelBlocks is what the helper keeps in with the tunnel, killSwitch being
// whether the kill-switch goes up with it. With IPv6 sent around the tunnel the
// system's DNS servers at IPv6 addresses are around it too: leak protection holds
// the questions to them.
func tunnelBlocks(killSwitch bool) tunclient.Blocks {
	mode := ipv6Mode()
	return tunclient.Blocks{
		KillSwitch: killSwitch, AllowLAN: allowLANTraffic(), IPv6Around: helperIPv6Around(),
		IPv6:    mode == enginecfg.IPv6Blocked,
		IPv6DNS: mode == enginecfg.IPv6Direct && settingsNow().DNSLeakProtection,
	}
}

// tunnelLost is called when the helper reports the tunnel gone without us
// asking. It brings the app's state in line with reality — and, because the
// server's engine and its forwarder are still running here, it goes through the
// normal teardown rather than only rewriting the status.
//
// h is the connection that brought the news: it speaks about its own tunnel, and
// by the time the message is read another may be up.
func tunnelLost(h *tunclient.Client, reason string) {
	connectionLost(reason, func(cm *connManager) bool { return cm.tunRemote == tunStopper(h) })
}

// serverIPsToAllow collects the addresses the engines will dial, for the
// kill-switch allow-list.
//
// Read out of the configuration, so that what the block permits is what the
// engine was told to connect to. In a tunnel that is the engine behind it, and the
// server is known to that one alone: dials names it. A server elsewhere got by
// without it, because the tunnel takes that engine's connection over and makes it from
// the helper; one in the local network it leaves alone, and with that network
// blocked the connection was dropped. The app resolves a server's name before connecting (see
// preResolveHost), so these are addresses by the time they get here; anything
// that is still a name is skipped rather than guessed at, and the cgroup rule
// in the helper is what covers that case.
func serverIPsToAllow(cfg map[string]interface{}, dials []string) []string {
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
	for _, d := range dials {
		add(d)
	}
	if len(out) > api.MaxServerIPs {
		out = out[:api.MaxServerIPs]
	}
	return out
}
