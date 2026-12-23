package core

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"vair/internal/killswitch"
	"vair/internal/link"
	"vair/internal/osutil"
	"vair/internal/sysproxy"
)

// PROXY mode: the engine behind the local HTTP and SOCKS ports.

// startProxyConnectionXray runs the xray-backed proxy path for a single node:
// build the config and hand off to runXrayProxyConfig for the shared spawn/
// wait/finalize sequence (also used by the chain path).
func startProxyConnectionXray(cm *connManager, entry *ConfigEntry, n *link.Node, connTab string) {
	noteCertCheckOnXray(n)
	runXrayProxyConfig(cm, entry, n.Name, connTab, nil, nil, func(intHTTPPort, intSOCKSPort int) map[string]interface{} {
		return proxySession("xray").Xray([]*link.Node{n}, intHTTPPort, intSOCKSPort)
	})
}

// runXrayProxyConfig is the shared xray proxy spawn path used by both the
// single-node connect and the multi-hop chain connect. It allocates the user-
// visible + internal ports, builds the config via build() (given the internal
// ports), spawns xray, waits for readiness (or an early crash), and hands off
// to finalizeProxyConnection. chain/chainRaws are the ordered hop labels/raws
// for a chain connection (both nil for a single node), passed through to
// ConnState. entry is the representative entry (the chain's entry hop) used for
// index/raw/error reporting; name is what the conn-bar shows.
func runXrayProxyConfig(cm *connManager, entry *ConfigEntry, name, connTab string, chain, chainRaws []string, build func(intHTTPPort, intSOCKSPort int) map[string]interface{}) {
	httpPort, socksPort, perr := claimProxyPorts()
	if perr != nil {
		setConnError(cm, entry, perr.Error())
		return
	}

	// The user-visible ports above are what apps connect to (system proxy
	// points at httpPort). xray itself listens on internal ports — bytes
	// flow ext → counter → int → xray. The forwarder is a transparent
	// localhost TCP relay that tallies bytes per direction.
	intHTTPPort, e1 := findFreePort()
	if e1 != nil {
		setConnError(cm, entry, "no free port for xray http")
		return
	}
	intSOCKSPort, e2 := findFreePort()
	if e2 != nil {
		setConnError(cm, entry, "no free port for xray socks")
		return
	}

	xrayCfg := build(intHTTPPort, intSOCKSPort)
	if xrayCfg == nil {
		setConnError(cm, entry, "xray: could not build config")
		return
	}
	// Dedicated source-fetch inbound: subscription refreshes connect here and are
	// PINNED to the proxy outbound ahead of the mode rules, so they always ride
	// the tunnel. Through the regular inbound they'd be routed by destination —
	// and both RU modes can classify a subscription host as "direct", which on a
	// censored network means the refresh dies the moment the VPN is the only way
	// out (the exact case the user connects for). Best-effort: on a port error
	// the fetch falls back to the regular proxy port.
	intSrcPort := 0
	if pf, e3 := findFreePort(); e3 == nil {
		intSrcPort = pf
		injectSourceFetchInbound(xrayCfg, pf)
	}
	tmpPath, err := writeTempJSON(xrayCfg, "xray-conn")
	if err != nil {
		setConnError(cm, entry, err.Error())
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, state.xrayBin, "run", "-c", tmpPath)
	// Point xray at the asset dir so external geo files (ext:geosite-ru-blocked.dat
	// etc.) resolve even if the exe-dir fallback ever changes.
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+ruleSetRoot())
	osutil.PrepareProc(cmd)

	// xray writes its console log to STDOUT (unlike sing-box, which uses
	// stderr), so capture both. Stream them into the Logs panel and keep a
	// short tail so we can still report the real error if xray crashes at
	// startup.
	stdoutPipe, _ := cmd.StdoutPipe()
	stderrPipe, _ := cmd.StderrPipe()
	var tailMu sync.Mutex
	var tail []string
	sink := func(line string) {
		tailMu.Lock()
		tail = append(tail, line)
		if len(tail) > 6 {
			tail = tail[len(tail)-6:]
		}
		tailMu.Unlock()
	}

	if err = cmd.Start(); err != nil {
		cancel()
		os.Remove(tmpPath)
		setConnError(cm, entry, "xray start: "+err.Error())
		return
	}
	tieToVair(cmd)

	go pumpProcLog("xray", stdoutPipe, sink)
	go pumpProcLog("xray", stderrPipe, sink)

	// Watch for immediate crash in background.
	exitCh := make(chan error, 1)
	go func() { exitCh <- cmd.Wait() }()

	// Wait for xray HTTP port OR an immediate crash, whichever comes first.
	portResult := make(chan bool, 1)
	go func() {
		portResult <- waitForPort(intHTTPPort, time.Now().Add(xrayConnTimeout))
	}()

	select {
	case exitErr := <-exitCh:
		// xray exited before the port opened — report why (engineFailure).
		cancel()
		os.Remove(tmpPath)
		tailMu.Lock()
		errMsg := engineFailure(strings.Join(tail, "\n"))
		tailMu.Unlock()
		if errMsg == "" {
			if exitErr != nil {
				errMsg = exitErr.Error()
			} else {
				errMsg = "xray exited unexpectedly"
			}
		}
		setConnError(cm, entry, engineErrorText("xray", errMsg))
		return
	case ready := <-portResult:
		if !ready {
			cancel()
			os.Remove(tmpPath)
			setConnError(cm, entry, "xray: port not ready after timeout")
			return
		}
	}

	// xray is now listening on the internal ports — hand off to the shared
	// post-spawn block (byte counters, system proxy, ConnState, tickers).
	finalizeProxyConnection(cm, entry, name, connTab, cmd, cancel, tmpPath, exitCh,
		httpPort, socksPort, intHTTPPort, intSOCKSPort, intSrcPort, chain, chainRaws)
}

// startProxyConnectionSingbox runs the pure-sing-box proxy path for the
// UDP-family protocols (Hysteria2/TUIC) that xray can't dial. Same shape as
// the xray path — spawn sing-box on internal HTTP+SOCKS ports, wait for the
// HTTP port (or an early crash), then hand off to finalizeProxyConnection.
// The byte counters work here exactly as in the xray path: proxy mode has a
// real local HTTP/SOCKS hop to instrument (unlike pure-sing-box TUN).
func startProxyConnectionSingbox(cm *connManager, entry *ConfigEntry, n *link.Node, connTab string) {
	runSingboxProxyConfig(cm, entry, n.Name, connTab, nil, nil,
		func(intHTTPPort, intSOCKSPort int) map[string]interface{} {
			return proxySession("singbox").SingboxProxy([]*link.Node{n}, intHTTPPort, intSOCKSPort)
		})
}

// runSingboxProxyConfig is the shared sing-box proxy spawn path: allocate the
// user-visible and internal ports, build the config with build(), spawn, wait
// for the port (or an early crash), then finalize. Used by the single-node
// connect and by a chain whose hops sing-box carries.
func runSingboxProxyConfig(cm *connManager, entry *ConfigEntry, name, connTab string,
	chain, chainRaws []string, build func(intHTTPPort, intSOCKSPort int) map[string]interface{}) {
	httpPort, socksPort, perr := claimProxyPorts()
	if perr != nil {
		setConnError(cm, entry, perr.Error())
		return
	}
	intHTTPPort, e1 := findFreePort()
	if e1 != nil {
		setConnError(cm, entry, "no free port for sing-box http")
		return
	}
	intSOCKSPort, e2 := findFreePort()
	if e2 != nil {
		setConnError(cm, entry, "no free port for sing-box socks")
		return
	}

	cfg := build(intHTTPPort, intSOCKSPort)
	if cfg == nil {
		setConnError(cm, entry, "sing-box: this configuration cannot be built for sing-box")
		return
	}
	// Pin source fetches to the tunnel (see runXrayProxyConfig for the rationale).
	intSrcPort := 0
	if pf, e3 := findFreePort(); e3 == nil {
		intSrcPort = pf
		injectSourceFetchInboundSingbox(cfg, pf)
	}
	tmpPath, err := writeTempJSON(cfg, "singbox-conn")
	if err != nil {
		setConnError(cm, entry, err.Error())
		return
	}
	if debugPath := osutil.RuntimePath("last-singbox-proxy.json"); true {
		data, _ := json.MarshalIndent(cfg, "", "  ")
		os.WriteFile(debugPath, data, 0644)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, state.singboxBin, "run", "-c", tmpPath)
	cmd.Stdout = io.Discard
	osutil.PrepareProc(cmd)
	stderrPipe, _ := cmd.StderrPipe()
	var tailMu sync.Mutex
	var tail []string

	if err = cmd.Start(); err != nil {
		cancel()
		os.Remove(tmpPath)
		setConnError(cm, entry, "sing-box start: "+err.Error())
		return
	}
	tieToVair(cmd)

	go pumpProcLog("singbox", stderrPipe, func(line string) {
		tailMu.Lock()
		tail = append(tail, line)
		if len(tail) > 6 {
			tail = tail[len(tail)-6:]
		}
		tailMu.Unlock()
	})

	exitCh := make(chan error, 1)
	go func() { exitCh <- cmd.Wait() }()
	portResult := make(chan bool, 1)
	go func() {
		portResult <- waitForPort(intHTTPPort, time.Now().Add(singboxConnTimeout))
	}()

	select {
	case exitErr := <-exitCh:
		cancel()
		os.Remove(tmpPath)
		tailMu.Lock()
		errMsg := engineFailure(strings.Join(tail, "\n"))
		tailMu.Unlock()
		if errMsg == "" {
			if exitErr != nil {
				errMsg = exitErr.Error()
			} else {
				errMsg = "sing-box exited unexpectedly"
			}
		}
		setConnError(cm, entry, "sing-box: "+errMsg)
		return
	case ready := <-portResult:
		if !ready {
			cancel()
			os.Remove(tmpPath)
			setConnError(cm, entry, "sing-box: port not ready after timeout")
			return
		}
	}

	finalizeProxyConnection(cm, entry, name, connTab, cmd, cancel, tmpPath, exitCh,
		httpPort, socksPort, intHTTPPort, intSOCKSPort, intSrcPort, chain, chainRaws)
}

// finalizeProxyConnection performs the post-spawn steps shared by every
// proxy backend (xray or sing-box): stand up the byte-counting forwarders
// in front of the engine's internal HTTP/SOCKS ports, point the system
// proxy at httpPort, record the connected ConnState, and start the uptime
// /stats tickers. On forwarder failure it tears the just-spawned engine
// down (mainCancel + tmp cleanup) and reports the error. The engine
// process must already be listening on intHTTPPort/intSOCKSPort.
func finalizeProxyConnection(cm *connManager, entry *ConfigEntry, name, connTab string,
	mainCmd *exec.Cmd, mainCancel context.CancelFunc, tmpPath string, exitCh <-chan error,
	httpPort, socksPort, intHTTPPort, intSOCKSPort, intSrcPort int, chain, chainRaws []string) {

	counter := &trafficCounter{}
	// What this session is being built with, for the panel that answers "what is
	// actually running" — the settings dialog only ever answers "what will run
	// next time". Taken before anything can change underneath it.
	facts := captureSessionFacts(engineName(mainCmd))
	fwdCtx, fwdCancel := context.WithCancel(context.Background())
	// 127.0.0.1, 0.0.0.0 when "allow LAN" is on, or a custom address together
	// with 127.0.0.1 (see proxyListenHosts).
	for _, host := range proxyListenHosts() {
		if _, err := startCountingForwarder(fwdCtx, host, httpPort, intHTTPPort, counter, "proxy-http"); err != nil {
			fwdCancel()
			mainCancel()
			os.Remove(tmpPath)
			setConnError(cm, entry, "proxy http counter: "+err.Error())
			return
		}
		if _, err := startCountingForwarder(fwdCtx, host, socksPort, intSOCKSPort, counter, "proxy-socks"); err != nil {
			fwdCancel()
			mainCancel()
			os.Remove(tmpPath)
			setConnError(cm, entry, "proxy socks counter: "+err.Error())
			return
		}
	}

	// Non-system-proxy mode: leave the Windows proxy settings alone — only apps
	// explicitly pointed at the local HTTP/SOCKS ports go through the tunnel.
	if !noSystemProxyEnabled() {
		if err := sysproxy.Set(httpPort, dpiProxySites()); err != nil {
			vlog("error", "system proxy: not set: %v — only programs pointed at port %d themselves go through the VPN", err, httpPort)
		}
	}

	cm.mu.Lock()
	cm.cmd = mainCmd
	cm.cancel = mainCancel
	cm.tmpCfg = tmpPath
	cm.counter = counter
	cm.fwdCancel = fwdCancel
	cm.startedWith = facts
	cm.state = ConnState{
		Status: ConnConnected, Checking: true, Mode: ModeProxy, ConnTab: connTab, ConnRaw: entry.Raw,
		EntryIndex: entry.Index, EntryName: name,
		HTTPPort: httpPort, SOCKSPort: socksPort, SrcFetchPort: intSrcPort,
		StartedAt: time.Now(),
		Chain:     chain,
		ChainRaws: chainRaws,
	}
	cm.mu.Unlock()
	// A proxy session is not a tunnel: a block the last TUN session left for
	// its successor has no successor, and holding everyone but the proxy's
	// users offline is the proxy kill-switch — which has a setting of its own.
	// When that switch is on its block is the session's own too, and the
	// engage below replaces the one standing in a single step: releasing it
	// here first left a moment with neither.
	if !proxyKillSwitchEnabled() || persistentKillSwitchEnabled() || !killswitch.ProxyBlockIsSessions {
		killswitch.ReleaseSession()
	}
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	// Before the question, not after — see the TUN path. A failed check tears the
	// session down and takes the system proxy with it; without the block already
	// on, the machine would be handed straight back to its ordinary connection.
	engageProxyKillSwitch()
	dropBlockNobodyWants(ModeProxy)
	// Same question TUN asks before it believes itself: does anything actually
	// go through? A listener that answers the browser and nothing else is the
	// proxy-mode shape of "connected with no traffic".
	if !verifyProxyCarriesTraffic(cm, mainCmd, entry, connTab) {
		return
	}
	// "last connected" badge: for a single node it's that node; for a chain it's
	// the EXIT hop (the egress config — what the user thinks of as "where I came
	// out"), i.e. the last raw in chainRaws. After the check, as the TUN paths
	// do: recorded before it, a session that never carried anything became the
	// one a restore on the next start would bring back.
	if len(chainRaws) > 0 {
		recordLastConnected(chainRaws[len(chainRaws)-1], chainRaws, ModeProxy)
	} else {
		recordLastConnected(entry.Raw, nil, ModeProxy)
	}
	// No interface to watch in proxy mode; the engine dying is the whole of it,
	// and it left "connected" on screen with a listener nobody was serving.
	watchSession(cm, mainCmd, exitCh, "")
	startUptimeTicker(cm)
	startStatsTicker(cm)
	if len(chain) > 0 {
		vlog("info", "connected (chain): %s — HTTP :%d / SOCKS :%d", name, httpPort, socksPort)
	} else {
		vlog("info", "connected (proxy): %s — HTTP :%d / SOCKS :%d", name, httpPort, socksPort)
	}
}
