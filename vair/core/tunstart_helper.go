package core

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"vair/helper/api"

	"vair/internal/link"

	"vair/internal/osutil"

	"vair/internal/tunclient"
)

// The TUN connect when the engine runs in the privileged helper: always on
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

// startTUNViaHelper is the pure-sing-box TUN connect sequence when the engine
// runs in the helper.
//
// Deliberately not a variant of the local one. That function is mostly about
// owning a process — a stderr pipe scanned for a crash reason, a startup
// timeout racing an early exit, a context to cancel. None of it applies here:
// the helper validates before starting, answers with the reason if it refuses,
// and streams the engine's output to us over the socket.
func startTUNViaHelper(cm *connManager, entry *ConfigEntry, name, connTab, tunIface string, cfg map[string]interface{}, chain, chainRaws []string) {
	// Same debug artefact the local path writes, so a bug report looks the same
	// on both platforms.
	if data, err := json.MarshalIndent(cfg, "", "  "); err == nil {
		os.WriteFile(osutil.RuntimePath("last-singbox-tun.json"), data, 0o600) //nolint:errcheck
	}
	facts := captureSessionFacts("sing-box")

	remote, err := startTUNInHelper(cfg, killSwitchEnabled())
	if err != nil {
		setConnError(cm, entry, "helper: "+err.Error())
		return
	}

	cm.mu.Lock()
	cm.tunRemote = remote
	// No local process, no counter: the engine is not our child and there is no
	// local hop to instrument, exactly as in the local pure-sing-box path.
	cm.cmd, cm.cancel, cm.tmpCfg = nil, nil, ""
	cm.xrayCmd, cm.xrayCancel, cm.xrayTmpCfg, cm.hopHTTPPort = nil, nil, "", 0
	cm.counter, cm.fwdCancel = nil, nil
	cm.startedWith = facts
	cm.state = ConnState{
		Status: ConnConnected, Checking: true, Mode: ModeTUN, ConnTab: connTab, ConnRaw: entry.Raw,
		EntryIndex: entry.Index, EntryName: name,
		TUNIface: tunIface, StartedAt: time.Now(),
		StatsUnavailable: true,
		Chain:            chain, ChainRaws: chainRaws,
	}
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})

	if !afterHelperTunnelUp(cm, entry, connTab, tunIface) {
		return
	}
	recordLastConnected(entry.Raw, nil, ModeTUN)
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	startUptimeTicker(cm)
}

// afterHelperTunnelUp is what the local TUN paths do once the engine is up
// (connect_tun.go), for a tunnel the helper runs. It used to be none of it: the
// Session panel described the settings instead of the session (no record of
// what it was built with, so "not connected" in the leak-check row), nothing
// checked that the tunnel carried a single packet, and the leak check — which
// that check starts — never ran for a Linux tunnel at all.
//
// The block is already up: start_tun carried the kill-switch.
func afterHelperTunnelUp(cm *connManager, entry *ConfigEntry, connTab, tunIface string) bool {
	engagePersistentKillSwitch(tunIface)
	dropBlockNobodyWants(ModeTUN)
	// No local engine process: the session is ours while cm.cmd stays nil.
	return verifyTUNCarriesTraffic(cm, nil, entry, connTab)
}

// startHybridTUNViaHelper finishes a hybrid TUN connect when the sing-box
// front-end runs in the helper.
//
// The xray child is already running as our own unprivileged process and stays
// that way — it speaks the VLESS/Trojan/… protocol to the real server and
// offers a local SOCKS hop, none of which needs privilege. The helper's
// sing-box dials that hop over loopback.
//
// Which leaves the loop this arrangement invites: xray's own connection to the
// server would itself be captured by the tunnel and fed back through the proxy.
// HybridTUN already guards it twice — a carve-out for the engine
// binaries by path (which works here, since the unit grants CAP_SYS_PTRACE)
// and, as the backstop that actually carries the weight, a direct route for
// the server's IP.
func startHybridTUNViaHelper(cm *connManager, entry *ConfigEntry, n *link.Node, connTab, tunIface string, cfg map[string]interface{}, parts hybridParts) {
	if data, err := json.MarshalIndent(cfg, "", "  "); err == nil {
		os.WriteFile(osutil.RuntimePath("last-singbox-hybrid.json"), data, 0o600) //nolint:errcheck
	}
	facts := parts.facts
	if facts == nil {
		facts = captureSessionFacts("xray + sing-box")
	}

	remote, err := startTUNInHelper(cfg, killSwitchEnabled())
	if err != nil {
		// The front-end never came up, so the session does not exist — take the
		// xray child and its accounting down with it rather than leaving an
		// orphan listening on a local port.
		parts.stop()
		setConnError(cm, entry, "helper: "+err.Error())
		return
	}

	connName := n.Name
	if parts.isChain {
		connName = strings.Join(parts.chainLabels, " → ")
	}

	cm.mu.Lock()
	cm.tunRemote = remote
	cm.cmd, cm.cancel, cm.tmpCfg = nil, nil, "" // the front-end is not our child
	cm.xrayCmd = parts.xrayCmd
	cm.xrayCancel = parts.xrayCancel
	cm.xrayTmpCfg = parts.xrayTmp
	cm.hopHTTPPort = parts.hopHTTPPort
	cm.counter = parts.counter
	cm.fwdCancel = parts.fwdCancel
	cm.startedWith = facts
	cm.state = ConnState{
		Status: ConnConnected, Checking: true, Mode: ModeTUN, ConnTab: connTab, ConnRaw: entry.Raw,
		EntryIndex: entry.Index, EntryName: connName,
		TUNIface: tunIface, StartedAt: time.Now(),
		Chain: parts.chainLabels, ChainRaws: parts.chainRaws,
	}
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})

	if !afterHelperTunnelUp(cm, entry, connTab, tunIface) {
		return
	}
	if parts.isChain {
		recordLastConnected(parts.chainRaws[len(parts.chainRaws)-1], parts.chainRaws, ModeTUN)
	} else {
		recordLastConnected(entry.Raw, nil, ModeTUN)
	}
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	startUptimeTicker(cm)
	// Traffic stats DO work here, unlike the pure path: the local SOCKS hop
	// between the helper's sing-box and our xray is ours to count.
	startStatsTicker(cm)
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
