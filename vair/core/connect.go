package core

import (
	"strings"
	"vair/internal/enginecfg"
	"vair/internal/link"
)

// Starting a connection: what the user, AUTO and a restore call, up to the
// engine that carries it. connect_proxy.go and connect_tun.go go on from there.

// startProxyConnection is the user-facing entry point (called via
// `go startProxyConnection` from handleConnect). It holds actionMu for the
// whole sequence and connects on the active tab.
func startProxyConnection(entry *ConfigEntry) {
	cm := state.conn
	cm.actionMu.Lock()
	defer cm.actionMu.Unlock()
	state.mu.RLock()
	connTab := state.activeTab
	state.mu.RUnlock()
	startProxyConnectionOnTab(entry, connTab)
}

// startProxyConnectionOnTab runs the proxy connect sequence for a config that
// lives on the given tab. The caller MUST already hold cm.actionMu (the public
// wrapper above, or the auto-supervisor via TryLock) — this serialises against
// concurrent connect/disconnect flows. Passing connTab explicitly lets the
// supervisor connect a candidate on a non-active tab and still label ConnState
// with the right tab.
func startProxyConnectionOnTab(entry *ConfigEntry, connTab string) {
	cm := state.conn
	stopConnectionLocked(cm, true, false) // proxy→proxy: keep the system proxy set

	// A proxy session has no adapter, but it does have an engine, and the sweep
	// that runs at a start kills engines by path — including the one this is
	// about to spawn. The barrier is the same one the TUN paths take.
	awaitTUNReap()

	n, err := link.ParseNode(entry.Raw)
	if err != nil {
		setConnError(cm, entry, err.Error(), connTab)
		return
	}
	entry.mu.Lock()
	entry.Protocol = string(n.Kind)
	entry.mu.Unlock()

	if reason := enginecfg.UnsupportedReason(n); reason != "" {
		setConnError(cm, entry, reason, connTab)
		return
	}

	// Pre-resolve the VPN server hostname on the Go side so xray gets a
	// numeric IP for its outbound. Cheap, idempotent (no-op if the host
	// is already an IP literal), and lets the kill-switch path actually
	// boot — when strict_route is on, xray can't reach the OS resolver
	// on UDP/53 to do this resolution itself.
	if err := preResolveHost(n); err != nil {
		setConnError(cm, entry, "resolve server: "+err.Error(), connTab)
		return
	}
	// The address this connection dials: the VPN servers' bypass acts on its
	// handshake (ensureVPNTarget), or the DPI bypass keeps it out of its
	// interception (noteVPNServers).
	ensureVPNConnTarget(n)
	noteVPNServers(n.Host)

	cm.mu.Lock()
	cm.state = ConnState{Status: ConnConnecting, Mode: ModeProxy, EntryIndex: entry.Index, EntryName: n.Name, ConnTab: connTab, ConnRaw: entry.Raw}
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})

	// Engine branch: TCP-family (VLESS/VMess/Trojan/SS) goes through xray;
	// UDP-family (Hysteria2/TUIC) goes through a pure-sing-box process.
	// Both converge on finalizeProxyConnection for the counter/system-proxy
	// /state wiring.
	if enginecfg.EngineForNode(n) == "singbox" {
		startProxyConnectionSingbox(cm, entry, n, connTab)
		return
	}
	startProxyConnectionXray(cm, entry, n, connTab)
}

// startProxyChain is the user-facing entry point for a multi-hop chain (called
// via `go startProxyChain` from handleConnectChain). It holds actionMu for the
// whole sequence and connects on the active tab. entries[0] is the FIRST hop
// (entry), entries[len-1] is the EXIT. Chains are xray-only; mode selects
// proxy or TUN.
func startChain(entries []*ConfigEntry, mode ConnMode) {
	cm := state.conn
	cm.actionMu.Lock()
	defer cm.actionMu.Unlock()
	state.mu.RLock()
	connTab := state.activeTab
	state.mu.RUnlock()
	startChainOnTab(entries, connTab, mode)
}

// startChainOnTab runs the chain connect sequence (proxy or TUN per mode).
// Caller MUST hold cm.actionMu. It parses + pre-resolves every hop, validates
// one engine can carry them all (ChainEngine), then builds a single
// multi-outbound xray config (Session.Xray) and connects. The
// representative entry for ConnState is the entry hop (entries[0]); the
// conn-bar shows the full "A → B" chain.
func startChainOnTab(entries []*ConfigEntry, connTab string, mode ConnMode) {
	cm := state.conn
	stopConnectionLocked(cm, mode != ModeTUN, false) // keep proxy only for a proxy chain

	if len(entries) < 2 {
		if len(entries) == 1 {
			// Degenerate "chain" of one — just connect it normally.
			if mode == ModeTUN {
				startTUNConnectionOnTab(entries[0], connTab)
			} else {
				startProxyConnectionOnTab(entries[0], connTab)
			}
			return
		}
		setConnError(cm, &ConfigEntry{}, "a chain needs at least 2 configs", connTab)
		return
	}

	nodes := make([]*link.Node, len(entries))
	labels := make([]string, len(entries))
	raws := make([]string, len(entries))
	for i, e := range entries {
		n, err := link.ParseNode(e.Raw)
		if err != nil {
			setConnError(cm, e, "chain hop parse: "+err.Error(), connTab)
			return
		}
		nodes[i] = n
		labels[i] = n.Name
		raws[i] = e.Raw
		noteCertCheckOnXray(n)
		e.mu.Lock()
		e.Protocol = string(n.Kind)
		e.mu.Unlock()
	}

	// Which engine carries what. One is the common case; two when the chain
	// mixes hops that only xray gets through (REALITY) with hops only sing-box
	// can dial at all (WireGuard, Hysteria2, TUIC).
	segs, reason := enginecfg.SplitChain(nodes)
	if reason != "" {
		setConnError(cm, entries[0], "chain: "+reason, connTab)
		return
	}
	engine := segs[0].Engine
	if len(segs) == 1 && engine == "singbox" {
		// A single sing-box run still prefers xray when xray could carry the lot
		// — that is where every chain ran before this.
		if eng, why := enginecfg.ChainEngine(nodes); why == "" {
			engine = eng
		}
	}

	// Pre-resolve every hop's server hostname (same reason as the single-node
	// path: lets the kill-switch/strict-route boot, and xray gets numeric IPs).
	for i, n := range nodes {
		if err := preResolveHost(n); err != nil {
			setConnError(cm, entries[0], "chain: resolve hop "+labels[i]+": "+err.Error(), connTab)
			return
		}
	}
	// Only the first hop is dialled from this machine; it is the one address the
	// DPI bypass must keep out of its interception (see noteVPNServers).
	if len(nodes) > 0 {
		ensureVPNConnTarget(nodes[0])
		noteVPNServers(nodes[0].Host)
	}

	chainName := strings.Join(labels, " → ")
	if mode == ModeTUN {
		cm.mu.Lock()
		cm.state = ConnState{Status: ConnConnecting, Mode: ModeTUN, EntryIndex: entries[0].Index, EntryName: chainName, ConnTab: connTab, ConnRaw: entries[0].Raw, Chain: labels, ChainRaws: raws}
		cm.mu.Unlock()
		state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
		awaitTUNReap()
		tunIface := tunIfaceName()
		claimTUNIface(tunIface) // the sweeps skip this one
		if len(segs) == 2 {
			setConnError(cm, entries[0], "chain: a chain that needs both engines runs in proxy mode for now — TUN is not wired for it yet", connTab)
			return
		}
		if engine == "singbox" {
			startTUNChainSingbox(cm, entries[0], nodes, chainName, connTab, tunIface, labels, raws)
			return
		}
		startTUNConnectionHybrid(cm, entries[0], nodes[0], connTab, tunIface, nodes, labels, raws)
		return
	}

	cm.mu.Lock()
	cm.state = ConnState{Status: ConnConnecting, Mode: ModeProxy, EntryIndex: entries[0].Index, EntryName: chainName, ConnTab: connTab, ConnRaw: entries[0].Raw, Chain: labels, ChainRaws: raws}
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})

	if len(segs) == 2 {
		startSplitChainProxy(cm, entries[0], segs, chainName, connTab, labels, raws)
		return
	}
	if engine == "singbox" {
		runSingboxProxyConfig(cm, entries[0], chainName, connTab, labels, raws,
			func(intHTTPPort, intSOCKSPort int) map[string]interface{} {
				return proxySession("singbox").SingboxProxy(nodes, intHTTPPort, intSOCKSPort)
			})
		return
	}
	runXrayProxyConfig(cm, entries[0], chainName, connTab, labels, raws, func(intHTTPPort, intSOCKSPort int) map[string]interface{} {
		return proxySession("xray").Xray(nodes, intHTTPPort, intSOCKSPort)
	})
}

// startTUNConnection is the user-facing entry point (called via
// `go startTUNConnection` from handleConnect). It holds actionMu for the whole
// sequence and connects on the active tab.
func startTUNConnection(entry *ConfigEntry) {
	cm := state.conn
	cm.actionMu.Lock()
	defer cm.actionMu.Unlock()
	state.mu.RLock()
	connTab := state.activeTab
	state.mu.RUnlock()
	startTUNConnectionOnTab(entry, connTab)
}

// startTUNConnectionOnTab runs the TUN connect sequence for a config on the
// given tab. The caller MUST already hold cm.actionMu (public wrapper above, or
// the auto-supervisor via TryLock). See startProxyConnectionOnTab for the
// rationale behind the explicit connTab parameter.
func startTUNConnectionOnTab(entry *ConfigEntry, connTab string) {
	// What TUN mode needs before it can start is platform-specific, and the old
	// check — "are we root?" — is the Windows question. On Linux the app is
	// deliberately never root; what it needs is a helper it can reach.
	if reason := tunPreconditionError(); reason != "" {
		setConnError(state.conn, entry, reason)
		return
	}
	if state.singboxBin == "" {
		setConnError(state.conn, entry, "sing-box not found. Pass path as 2nd arg: vair xray.exe sing-box.exe")
		return
	}
	cm := state.conn
	stopConnectionLocked(cm, false, false) // TUN: drop any system proxy from a prior proxy session

	// AFTER the teardown, not before it. This barrier is for a sweep an earlier
	// DISCONNECT left running; the teardown above no longer starts one, because
	// it was that sweep — a PowerShell launch 300-700ms behind the connect it
	// was supposed to precede — that removed the adapter the new session had
	// just created. sing-box then ran with no interface, the window still said
	// connected, and every packet went out the physical one. Switching again
	// only repeated it; the sweep on an explicit disconnect is what cleared it,
	// which is exactly what the user saw.
	awaitTUNReap()

	// NOTE: no removeTUNAdapter() here. Adapter names are unique per session
	// (vair-<unixtime>), so a fresh connect never collides with a stale adapter,
	// and wintun takes the previous one down when its handle closes.
	//
	// Ghosts left by a crashed engine ARE swept at startup — see
	// sweepGhostTunnelAtStart, which is what gives a machine its network back
	// after Vair was killed with a tunnel up. What that sweep does not touch is
	// the 1.10 adapter name, because a copy of 1.10 running right now is the one
	// thing that could own one; and it holds the same barrier this connect takes,
	// so it can never overlap the session being started here.

	n, err := link.ParseNode(entry.Raw)
	if err != nil {
		setConnError(cm, entry, err.Error())
		return
	}
	entry.mu.Lock()
	entry.Protocol = string(n.Kind)
	entry.mu.Unlock()

	if reason := enginecfg.UnsupportedReason(n); reason != "" {
		setConnError(cm, entry, reason)
		return
	}

	// Pre-resolve the VPN server hostname so xray gets a numeric IP for
	// its outbound. Critical in protected mode: strict_route + WFP
	// filter would block xray's UDP/53 attempt to the OS resolver, and
	// the tunnel would deadlock at startup waiting for DNS. Cheap
	// no-op in all other cases.
	if err := preResolveHost(n); err != nil {
		setConnError(cm, entry, "resolve server: "+err.Error())
		return
	}
	// The address this connection dials: the VPN servers' bypass acts on its
	// handshake (ensureVPNTarget), or the DPI bypass keeps it out of its
	// interception (noteVPNServers).
	ensureVPNConnTarget(n)
	noteVPNServers(n.Host)

	cm.mu.Lock()
	cm.state = ConnState{Status: ConnConnecting, Mode: ModeTUN, EntryIndex: entry.Index, EntryName: n.Name, ConnTab: connTab, ConnRaw: entry.Raw}
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})

	// Unique interface name per session avoids "file already exists".
	// Even if Windows hasn't fully cleaned the previous adapter kernel-side,
	// a new name means sing-box never conflicts with the old one.
	tunIface := tunIfaceName()
	claimTUNIface(tunIface) // the sweeps skip this one

	// Engine branch. TCP-family protocols use the hybrid path (sing-box TUN
	// front-end → xray outbound). UDP-family (Hysteria2/TUIC) run as a
	// single pure-sing-box process: cm.cmd = sing-box, cm.xrayCmd = nil.
	// stopConnectionLocked already no-ops on a nil xrayCmd, so teardown
	// needs no special-casing.
	if enginecfg.EngineForNode(n) == "singbox" {
		startTUNConnectionSingbox(cm, entry, n, connTab, tunIface)
		return
	}
	startTUNConnectionHybrid(cm, entry, n, connTab, tunIface, nil, nil, nil)
}
