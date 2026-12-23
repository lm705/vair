package core

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"vair/internal/link"
	"vair/internal/logbuf"
	"vair/internal/osutil"
)

// TUN mode with the engine run by the program itself. Where the helper service
// runs it, tunstart_helper.go.

// startTUNConnectionHybrid runs the hybrid TUN path for the TCP-family
// protocols: sing-box owns the TUN device and routing, an xray child holds
// the actual protocol outbound, and a byte-counter forwarder sits between
// them so per-session traffic stats work.
//
// chainNodes/chainLabels/chainRaws are set for a multi-hop chain (otherwise
// nil): the xray child then runs a chain config (entry → … → exit) instead of a
// single outbound. The sing-box TUN front-end and the entry-host carve-out are
// identical — only the xray outbound topology differs — so the rest of the path
// is unchanged. n is the ENTRY node (used for the ConnState representative); for a single node it's the only node.
func startTUNConnectionHybrid(cm *connManager, entry *ConfigEntry, n *link.Node, connTab, tunIface string, chainNodes []*link.Node, chainLabels, chainRaws []string) {

	isChain := len(chainNodes) > 1
	if !isChain {
		noteCertCheckOnXray(n) // a chain's hops are noted where it is assembled
	}
	// 1. Start xray as local HTTP+SOCKS proxy
	xrayHTTPPort, e1 := findFreePort()
	if e1 != nil {
		setConnError(cm, entry, "no free port for xray")
		return
	}
	xraySocksPort, e2 := findFreePort()
	if e2 != nil {
		setConnError(cm, entry, "no free port for xray socks")
		return
	}
	// The internal handoff sing-box dials: xray sends everything it receives to
	// the server, and its listeners take the per-launch login, whatever the
	// user's own setting for the proxy is (Session.XrayBehindTUN). The
	// user-facing LAN share is a listener of sing-box's.
	//
	// xray resolves the names it has to itself through the OS resolver: sing-box's
	// `ip_is_private → direct` rule lets the resulting packets out (the resolver
	// is the router at 192.168.x.1), so its DNS needs no override.
	session := tunSession()
	hops := chainNodes
	if !isChain {
		hops = []*link.Node{n}
	}
	xrayCfg := session.XrayBehindTUN(hops, xrayHTTPPort, xraySocksPort)
	if xrayCfg == nil {
		setConnError(cm, entry, fmt.Sprintf("xray: unsupported protocol %s", n.Kind))
		return
	}
	xrayTmpPath, err := writeTempJSON(xrayCfg, "xray-hybrid")
	if err != nil {
		setConnError(cm, entry, "xray config write: "+err.Error())
		return
	}
	// Save debug copy
	if debugPath := osutil.RuntimePath("last-xray-hybrid.json"); true {
		data, _ := json.MarshalIndent(xrayCfg, "", "  ")
		os.WriteFile(debugPath, data, 0644)
	}
	xrayCtx, xrayCancel := context.WithCancel(context.Background())
	xrayCmd := exec.CommandContext(xrayCtx, state.xrayBin, "run", "-c", xrayTmpPath)
	xrayCmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+ruleSetRoot())
	// xray logs to stdout (sing-box uses stderr) — capture both into the panel.
	xrayStdoutPipe, _ := xrayCmd.StdoutPipe()
	xrayStderrPipe, _ := xrayCmd.StderrPipe()
	osutil.PrepareProc(xrayCmd)
	if err = xrayCmd.Start(); err != nil {
		xrayCancel()
		os.Remove(xrayTmpPath)
		setConnError(cm, entry, "xray hybrid start: "+err.Error())
		return
	}
	tieToVair(xrayCmd)
	go xrayCmd.Wait() //nolint:errcheck // lets the process go once it has ended
	go pumpProcLog("xray", xrayStdoutPipe, nil)
	go pumpProcLog("xray", xrayStderrPipe, nil)
	// Wait for xray port
	if !waitForPort(xrayHTTPPort, time.Now().Add(xrayStartupTimeout)) {
		xrayCmd.Process.Kill() //nolint:errcheck
		xrayCancel()
		os.Remove(xrayTmpPath)
		setConnError(cm, entry, "xray hybrid: port not ready")
		return
	}
	vlog("info", "hybrid TUN: xray proxy on :%d/%d for %s", xrayHTTPPort, xraySocksPort, n.Network)

	// Insert a byte-counting forwarder between sing-box and xray's SOCKS
	// inbound. sing-box's `proxy` outbound dials this forwarder; the
	// forwarder relays into xray. xray remains unmodified. This is the
	// same trick used in proxy mode and gives us per-session traffic
	// stats with no protocol-specific code.
	counter := &trafficCounter{}
	// See finalizeProxyConnection: the configuration this session is built with,
	// recorded before it can change.
	facts := captureSessionFacts("xray + sing-box")
	fwdCtx, fwdCancel := context.WithCancel(context.Background())
	counterSocksPort, err := startCountingForwarder(fwdCtx, "127.0.0.1", 0, xraySocksPort, counter, relayLabelTUN)
	if err != nil {
		fwdCancel()
		xrayCmd.Process.Kill() //nolint:errcheck
		xrayCancel()
		os.Remove(xrayTmpPath)
		setConnError(cm, entry, "tun counter: "+err.Error())
		return
	}
	// 2. Build sing-box TUN config routing through xray proxy (via counter).
	cfg := hybridTUNConfig(session, hops, tunIface, counterSocksPort)

	// Everything above is unprivileged and stays ours on both platforms: the
	// xray child, the byte counter, the forwarder. Only the sing-box front-end
	// needs the tunnel device, so only it goes to the helper.
	if tunRunsInHelper() {
		startHybridTUNViaHelper(cm, entry, n, connTab, tunIface, cfg, hybridParts{
			xrayCmd: xrayCmd, xrayCancel: xrayCancel, xrayTmp: xrayTmpPath, hopHTTPPort: xrayHTTPPort,
			counter: counter, fwdCancel: fwdCancel,
			isChain: isChain, chainLabels: chainLabels, chainRaws: chainRaws,
			facts: facts,
		})
		return
	}

	tmpPath, err := writeTempJSON(cfg, "singbox-tun")
	if err != nil {
		fwdCancel()
		xrayCmd.Process.Kill() //nolint:errcheck
		xrayCancel()
		os.Remove(xrayTmpPath)
		setConnError(cm, entry, "singbox config write: "+err.Error())
		return
	}
	fmt.Printf("ℹ  sing-box hybrid config: %s\n", tmpPath)
	// Save debug copy
	if debugPath := osutil.RuntimePath("last-singbox-hybrid.json"); true {
		data, _ := json.MarshalIndent(cfg, "", "  ")
		os.WriteFile(debugPath, data, 0644)
	}

	// The kill-switch's block before the engine, not after it: see
	// engageStartBlock. Undone only if this start fails before the tunnel's
	// block replaces it.
	undoStartBlock := engageStartBlock()
	tunnelBlockUp := false
	defer func() {
		if !tunnelBlockUp {
			undoStartBlock()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, state.singboxBin, "run", "-c", tmpPath)
	stderrPipe, _ := cmd.StderrPipe()
	cmd.Stdout = io.Discard
	osutil.PrepareProc(cmd)

	if err = cmd.Start(); err != nil {
		cancel()
		os.Remove(tmpPath)
		fwdCancel()
		xrayCmd.Process.Kill() //nolint:errcheck
		xrayCancel()
		os.Remove(xrayTmpPath)
		setConnError(cm, entry, "sing-box start: "+err.Error())
		return
	}
	tieToVair(cmd)

	exitCh := make(chan error, 1)
	go func() { exitCh <- cmd.Wait() }()
	var stderrLines []string
	var stderrMu sync.Mutex
	// Write all sing-box stderr to a log file for debugging
	logPath := osutil.RuntimePath("last-singbox.log")
	logFile, _ := os.Create(logPath)
	go func() {
		if stderrPipe == nil {
			return
		}
		scanner := bufio.NewScanner(stderrPipe)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			// The connections panel and the rule counters read these lines, and
			// in TUN this pipe is their only source: the traffic itself never
			// passes through us. Before the gate, for the reason given there.
			offerToCounters("singbox", scanner.Bytes())
			// Gate on raw bytes before allocating — and cap the crash-tail
			// slice. Without the cap, stderrLines grew unbounded under a
			// verbose TUN flood (the source of the ~1 GB RAM spike).
			if !engineLineWanted("singbox", scanner.Bytes()) {
				continue
			}
			if !logs.Gate(logbuf.IsErrWarn(scanner.Bytes())) {
				continue
			}
			line := scanner.Text()
			stderrMu.Lock()
			stderrLines = append(stderrLines, line)
			if len(stderrLines) > 60 {
				stderrLines = append(stderrLines[:0], stderrLines[len(stderrLines)-50:]...)
			}
			stderrMu.Unlock()
			if logFile != nil {
				fmt.Fprintln(logFile, line)
			}
			logs.Add("singbox", logbuf.ParseLevel("singbox", line), line)
		}
		if logFile != nil {
			logFile.Close()
		}
	}()

	select {
	case <-exitCh:
		cancel()
		os.Remove(tmpPath)
		fwdCancel()
		xrayCmd.Process.Kill() //nolint:errcheck
		xrayCancel()
		os.Remove(xrayTmpPath)
		stderrMu.Lock()
		lines := stderrLines
		stderrMu.Unlock()
		errMsg := engineFailure(strings.Join(lines, "\n"))
		if errMsg == "" {
			errMsg = "sing-box crashed at startup"
		}
		setConnError(cm, entry, errMsg)
		return
	case <-time.After(tunStartupTimeout):
	}

	cm.mu.Lock()
	cm.cmd = cmd
	cm.cancel = cancel
	cm.tmpCfg = tmpPath
	cm.xrayCmd = xrayCmd
	cm.xrayCancel = xrayCancel
	cm.xrayTmpCfg = xrayTmpPath
	cm.hopHTTPPort = xrayHTTPPort
	cm.counter = counter
	cm.fwdCancel = fwdCancel
	cm.startedWith = facts
	connName := n.Name
	if isChain {
		connName = strings.Join(chainLabels, " → ")
	}
	cm.state = ConnState{
		Status: ConnConnected, Checking: true, Mode: ModeTUN, ConnTab: connTab, ConnRaw: entry.Raw,
		EntryIndex: entry.Index, EntryName: connName,
		TUNIface: tunIface, StartedAt: time.Now(),
		Chain: chainLabels, ChainRaws: chainRaws,
	}
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	// The block goes on BEFORE the tunnel is put to the question, not after.
	// The check can end the session, and a session ended without the block is a
	// machine back on its ordinary connection with its own address — which is
	// the one thing this setting exists to prevent. Engaging first means a
	// tunnel that turns out to carry nothing leaves the traffic stopped, and the
	// error says so.
	//
	// Two blocks: the tunnel's, which stops everything outside the tunnel for
	// as long as it is up (strict_route alone stops only DNS — see
	// tunnelblock_windows.go), and the persistent one, which outlives it.
	// The engine's inbound door, for the stacks that terminate connections in
	// the operating system. Here rather than at start-up: the rule names the
	// adapter, and the adapter does not exist until the engine has made it.
	if engineNeedsFirewallRule() {
		ensureEngineFirewallRule(tunIface)
	}
	engageTunnelBlock(tunIface)
	tunnelBlockUp = true
	engagePersistentKillSwitch(tunIface)
	dropBlockNobodyWants(ModeTUN)
	if !verifyTUNCarriesTraffic(cm, cmd, entry, connTab) {
		return
	}
	watchSession(cm, cmd, exitCh, tunIface)
	// last-connected badge → exit hop for a chain, else the single node.
	if isChain {
		recordLastConnected(chainRaws[len(chainRaws)-1], chainRaws, ModeTUN)
	} else {
		recordLastConnected(entry.Raw, nil, ModeTUN)
	}
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	startUptimeTicker(cm)
	startStatsTicker(cm)
}

// startTUNConnectionSingbox runs the pure-sing-box TUN path for the
// UDP-family protocols (Hysteria2/TUIC). A single sing-box process owns the
// TUN device AND holds the protocol outbound — there is no xray child and
// no local SOCKS hop, so the byte counter cannot be inserted and traffic
// stats are unavailable for the session (the UI surfaces this). cm.xrayCmd
// stays nil; stopConnectionLocked already no-ops on a nil xrayCmd.
func startTUNConnectionSingbox(cm *connManager, entry *ConfigEntry, n *link.Node, connTab, tunIface string) {
	cfg := singboxTUNConfig(tunSession(), []*link.Node{n}, tunIface)
	if cfg == nil {
		setConnError(cm, entry, fmt.Sprintf("sing-box: unsupported protocol %s", n.Kind))
		return
	}
	startTUNSingboxCfg(cm, entry, cfg, n.Name, connTab, tunIface, nil, nil)
}

// startTUNChainSingbox is the same for a chain sing-box carries — a WireGuard
// exit behind a proxy hop being the case that needs it.
func startTUNChainSingbox(cm *connManager, entry *ConfigEntry, nodes []*link.Node, name, connTab, tunIface string, chain, chainRaws []string) {
	cfg := singboxTUNConfig(tunSession(), nodes, tunIface)
	if cfg == nil {
		setConnError(cm, entry, "sing-box: this chain cannot be built")
		return
	}
	startTUNSingboxCfg(cm, entry, cfg, name, connTab, tunIface, chain, chainRaws)
}

// startTUNSingboxCfg spawns (or hands to the helper) a ready sing-box TUN
// config. name is what the connection bar shows; chain/chainRaws are set for a
// multi-hop connection and nil otherwise.
func startTUNSingboxCfg(cm *connManager, entry *ConfigEntry, cfg map[string]interface{}, name, connTab, tunIface string, chain, chainRaws []string) {
	if tunRunsInHelper() {
		startTUNViaHelper(cm, entry, name, connTab, tunIface, cfg, chain, chainRaws)
		return
	}

	facts := captureSessionFacts("sing-box")
	tmpPath, err := writeTempJSON(cfg, "singbox-tun")
	if err != nil {
		setConnError(cm, entry, "singbox config write: "+err.Error())
		return
	}
	fmt.Printf("ℹ  pure sing-box TUN config: %s\n", tmpPath)
	if debugPath := osutil.RuntimePath("last-singbox-tun.json"); true {
		data, _ := json.MarshalIndent(cfg, "", "  ")
		os.WriteFile(debugPath, data, 0644)
	}

	// The kill-switch's block before the engine, not after it: see
	// engageStartBlock. Undone only if this start fails before the tunnel's
	// block replaces it.
	undoStartBlock := engageStartBlock()
	tunnelBlockUp := false
	defer func() {
		if !tunnelBlockUp {
			undoStartBlock()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, state.singboxBin, "run", "-c", tmpPath)
	stderrPipe, _ := cmd.StderrPipe()
	cmd.Stdout = io.Discard
	osutil.PrepareProc(cmd)

	if err = cmd.Start(); err != nil {
		cancel()
		os.Remove(tmpPath)
		setConnError(cm, entry, "sing-box start: "+err.Error())
		return
	}
	tieToVair(cmd)

	exitCh := make(chan error, 1)
	go func() { exitCh <- cmd.Wait() }()
	var stderrLines []string
	var stderrMu sync.Mutex
	logPath := osutil.RuntimePath("last-singbox.log")
	logFile, _ := os.Create(logPath)
	go func() {
		if stderrPipe == nil {
			return
		}
		scanner := bufio.NewScanner(stderrPipe)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			// The connections panel and the rule counters read these lines, and
			// in TUN this pipe is their only source: the traffic itself never
			// passes through us. Before the gate, for the reason given there.
			offerToCounters("singbox", scanner.Bytes())
			// Gate on raw bytes before allocating — and cap the crash-tail
			// slice. Without the cap, stderrLines grew unbounded under a
			// verbose TUN flood (the source of the ~1 GB RAM spike).
			if !engineLineWanted("singbox", scanner.Bytes()) {
				continue
			}
			if !logs.Gate(logbuf.IsErrWarn(scanner.Bytes())) {
				continue
			}
			line := scanner.Text()
			stderrMu.Lock()
			stderrLines = append(stderrLines, line)
			if len(stderrLines) > 60 {
				stderrLines = append(stderrLines[:0], stderrLines[len(stderrLines)-50:]...)
			}
			stderrMu.Unlock()
			if logFile != nil {
				fmt.Fprintln(logFile, line)
			}
			logs.Add("singbox", logbuf.ParseLevel("singbox", line), line)
		}
		if logFile != nil {
			logFile.Close()
		}
	}()

	select {
	case <-exitCh:
		cancel()
		os.Remove(tmpPath)
		stderrMu.Lock()
		lines := stderrLines
		stderrMu.Unlock()
		errMsg := engineFailure(strings.Join(lines, "\n"))
		if errMsg == "" {
			errMsg = "sing-box crashed at startup"
		}
		setConnError(cm, entry, errMsg)
		return
	case <-time.After(tunStartupTimeout):
	}

	cm.mu.Lock()
	cm.cmd = cmd
	cm.cancel = cancel
	cm.tmpCfg = tmpPath
	// No xray child, no byte counter in the pure-sing-box TUN path.
	cm.xrayCmd = nil
	cm.xrayCancel = nil
	cm.xrayTmpCfg = ""
	cm.hopHTTPPort = 0
	cm.counter = nil
	cm.fwdCancel = nil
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
	// The block goes on BEFORE the tunnel is put to the question, not after.
	// The check can end the session, and a session ended without the block is a
	// machine back on its ordinary connection with its own address — which is
	// the one thing this setting exists to prevent. Engaging first means a
	// tunnel that turns out to carry nothing leaves the traffic stopped, and the
	// error says so.
	//
	// Two blocks: the tunnel's, which stops everything outside the tunnel for
	// as long as it is up (strict_route alone stops only DNS — see
	// tunnelblock_windows.go), and the persistent one, which outlives it.
	// The engine's inbound door, for the stacks that terminate connections in
	// the operating system. Here rather than at start-up: the rule names the
	// adapter, and the adapter does not exist until the engine has made it.
	if engineNeedsFirewallRule() {
		ensureEngineFirewallRule(tunIface)
	}
	engageTunnelBlock(tunIface)
	tunnelBlockUp = true
	engagePersistentKillSwitch(tunIface)
	dropBlockNobodyWants(ModeTUN)
	if !verifyTUNCarriesTraffic(cm, cmd, entry, connTab) {
		return
	}
	watchSession(cm, cmd, exitCh, tunIface)
	recordLastConnected(entry.Raw, nil, ModeTUN)
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	startUptimeTicker(cm)
	// startStatsTicker self-terminates immediately on a nil counter — no
	// traffic stats for this path, by design (see SingboxTUN).
}
