package core

import (
	"context"
	"errors"
	"fmt"

	"vair/internal/killswitch"
	"vair/internal/link"
	"vair/internal/sysproxy"
)

// PROXY mode: the engine behind the local HTTP and SOCKS ports.

// proxyPorts are the ports of a proxy session. Programs connect to http and
// socks, where the byte counters listen; the engine is behind them on ports of
// its own.
type proxyPorts struct {
	http, socks             int
	engineHTTP, engineSOCKS int
	srcFetch                int // the engine's port for Vair's own requests; 0 without one
}

func claimSessionPorts() (p proxyPorts, err error) {
	if p.http, p.socks, err = claimProxyPorts(); err != nil {
		return p, err
	}
	if p.engineHTTP, err = findFreePort(); err == nil {
		p.engineSOCKS, err = findFreePort()
	}
	if err != nil {
		return p, errors.New("no free port for the engine")
	}
	return p, nil
}

// addSourceFetch gives the engine a port for Vair's own requests, pinned to the
// proxy outbound ahead of the mode's rules. Through the ordinary port they
// would be routed by destination, and the RU modes can send a subscription's
// host out directly — on a censored network the refresh then fails exactly when
// the VPN is the only way out. Without a free port they use the ordinary one.
func (p *proxyPorts) addSourceFetch(engine string, cfg map[string]interface{}, exit *link.Node) {
	port, err := findFreePort()
	if err != nil {
		return
	}
	p.srcFetch = port
	if engine == "xray" {
		injectSourceFetchInbound(cfg, port)
	} else {
		injectSourceFetchInboundSingbox(cfg, port, exit)
	}
}

func (p *connPlan) startProxy(ctx context.Context, cm *connManager) error {
	if len(p.halves) == 2 {
		return p.startSplitChain(ctx, cm)
	}
	ports, err := claimSessionPorts()
	if err != nil {
		return err
	}
	session := proxySession(p.engine)
	var parts sessionParts
	if parts.directUDP, err = openDirectUDP(session); err != nil {
		return err
	}
	facts := captureSessionFacts("xray")
	within := xrayConnTimeout
	var cfg map[string]interface{}
	if p.engine == "singbox" {
		facts, within = captureSessionFacts("sing-box"), singboxConnTimeout
		cfg = session.SingboxProxy(p.nodes, ports.engineHTTP, ports.engineSOCKS)
	} else {
		cfg = session.Xray(p.nodes, ports.engineHTTP, ports.engineSOCKS)
	}
	if cfg == nil {
		parts.stop()
		return fmt.Errorf("%s: this configuration cannot be built", facts.Engine)
	}
	exit := p.nodes[len(p.nodes)-1]
	facts.SiteNames = siteNames(exit)
	ports.addSourceFetch(p.engine, cfg, exit)
	noteEngineConfig(p.engine+"-proxy", cfg)
	engine, err := startEngine(p.engine, cfg, p.engine+"-proxy")
	if err != nil {
		parts.stop()
		return err
	}
	parts.engines = []*engineProc{engine}
	if err := engine.listening(ctx, ports.engineHTTP, within); err != nil {
		parts.stop()
		return err
	}
	return p.openProxy(ctx, cm, ports, parts, facts)
}

// openProxy puts the session up around engines that are listening already: the
// counters on the ports programs use, the system proxy, the kill-switch, the
// check.
func (p *connPlan) openProxy(ctx context.Context, cm *connManager, ports proxyPorts, parts sessionParts, facts *sessionFacts) error {
	parts.counter = &trafficCounter{}
	fwdCtx, fwdCancel := context.WithCancel(context.Background())
	parts.fwdCancel = fwdCancel
	// 127.0.0.1, 0.0.0.0 when "allow LAN" is on, or a custom address together
	// with 127.0.0.1 (see proxyListenHosts).
	for _, host := range proxyListenHosts() {
		_, err := startCountingForwarder(fwdCtx, host, ports.http, ports.engineHTTP, parts.counter, "proxy-http")
		if err == nil {
			_, err = startCountingForwarder(fwdCtx, host, ports.socks, ports.engineSOCKS, parts.counter, "proxy-socks")
		}
		if err != nil {
			parts.stop()
			return fmt.Errorf("local proxy: %w", err)
		}
	}

	// With "Set system proxy" off only the programs pointed at the ports go
	// through the tunnel.
	if !noSystemProxyEnabled() {
		setSystemProxy(ports.http)
	}

	st := p.state(ConnConnected)
	st.HTTPPort, st.SOCKSPort, st.SrcFetchPort = ports.http, ports.socks, ports.srcFetch
	session := cm.goesUp(st, parts, facts)
	// A proxy session is not a tunnel: a block the last TUN session left for
	// its successor has no successor, and holding everyone but the proxy's
	// users offline is the proxy kill-switch — which has a setting of its own.
	// When that switch is on its block is the session's own too, and the
	// engage below replaces the one standing in a single step: releasing it
	// here first left a moment with neither.
	if !proxyKillSwitchEnabled() || persistentKillSwitchEnabled() || !killswitch.ProxyBlockIsSessions {
		killswitch.ReleaseSession()
	}
	// Before the question, not after — see the TUN path. A failed check tears the
	// session down and takes the system proxy with it; without the block already
	// on, the machine would be handed straight back to its ordinary connection.
	engageProxyKillSwitch()
	dropBlockNobodyWants(ModeProxy)
	// A listener that answers the browser and nothing else is the proxy-mode
	// shape of "connected with no traffic".
	if err := verifyCarriesTraffic(ctx, cm, session, ModeProxy); err != nil {
		return err
	}
	p.holds(cm, session, parts, "")
	vlog("info", "connected (proxy): %s — HTTP :%d / SOCKS :%d", p.name, ports.http, ports.socks)
	return nil
}

// setSystemProxy points the system proxy at port. A failure does not end the
// session — the port works — but nothing goes through it by itself then, and
// the user hears it.
func setSystemProxy(port int) {
	err := sysproxy.Set(port, dpiProxySites())
	if err == nil {
		return
	}
	vlog("error", "system proxy: not set: %v — only programs pointed at port %d themselves go through the VPN", err, port)
	if sysproxy.Available() { // where there is none to set, the window says so
		desktopNotify("Vair", notifySystemProxyNotSet(port))
	}
}

func notifySystemProxyNotSet(port int) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	if lang == "ru" {
		return fmt.Sprintf("Не удалось включить системный прокси. Через VPN идут только программы, в которых прокси 127.0.0.1:%d указан вручную.", port)
	}
	return fmt.Sprintf("The system proxy could not be set. Only programs set to the proxy 127.0.0.1:%d by hand go through the VPN.", port)
}
