package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"vair/internal/enginecfg"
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
	srcFetch                int             // the engine's port for Vair's own requests; 0 without one
	login                   enginecfg.Login // what that one asks for
}

func (p *proxyPorts) claimEngine() (err error) {
	if p.engineHTTP, err = findFreePort(); err == nil {
		p.engineSOCKS, err = findFreePort()
	}
	if err != nil {
		return errors.New("no free port for the engine")
	}
	return nil
}

// proxyListeners is what the ports programs use are asked to be. While it is the
// same, the ones that are open will do for another server.
func proxyListeners() string {
	http, socks := currentProxyPorts()
	return fmt.Sprint(proxyListenHosts(), http, socks)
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
	p.srcFetch, p.login = port, newSrcFetchLogin()
	if engine == "xray" {
		injectSourceFetchInbound(cfg, port, p.login)
	} else {
		injectSourceFetchInboundSingbox(cfg, port, p.login, exit)
	}
}

func (p *connPlan) startProxy(ctx context.Context, cm *connManager) (err error) {
	var ports proxyPorts
	if ports.http, ports.socks, err = claimProxyPorts(); err != nil {
		return err
	}
	l, facts, err := p.proxyLeg(ctx, &ports)
	if err != nil {
		return err
	}
	return p.openProxy(ctx, cm, ports, l, facts)
}

// proxyLeg starts what carries the connection to the server, on ports of its
// own that it adds to ports.
func (p *connPlan) proxyLeg(ctx context.Context, ports *proxyPorts) (*leg, *sessionFacts, error) {
	if err := ports.claimEngine(); err != nil {
		return nil, nil, err
	}
	l := p.newLeg(ports.engineHTTP, ports.engineSOCKS)
	start := p.startProxyEngine
	if p.exit != nil {
		start = p.startExitProxy
	} else if len(p.halves) == 2 {
		start = p.startSplitChain
	}
	facts, err := start(ctx, l, ports)
	if err != nil {
		l.stop()
		return nil, nil, err
	}
	if ports.srcFetch != 0 {
		port, login := ports.srcFetch, ports.login
		l.ask = func() *http.Transport { return makeSharedTransport(port, login.User, login.Pass) }
	}
	return l, facts, nil
}

func (p *connPlan) newLeg(httpPort, socksPort int) *leg {
	l := newLeg(p.name)
	l.http, l.socks = httpPort, socksPort
	l.nodes, l.servers = p.nodes, p.nodes[0].Dials()
	return l
}

func (p *connPlan) startProxyEngine(ctx context.Context, l *leg, ports *proxyPorts) (facts *sessionFacts, err error) {
	session := proxySession(p.engine)
	if l.directUDP, err = openDirectUDP(session); err != nil {
		return nil, err
	}
	facts = captureSessionFacts("xray")
	within := xrayConnTimeout
	var cfg map[string]interface{}
	if p.engine == "singbox" {
		facts, within = captureSessionFacts("sing-box"), singboxConnTimeout
		cfg = session.SingboxProxy(p.nodes, ports.engineHTTP, ports.engineSOCKS)
	} else {
		cfg = session.Xray(p.nodes, ports.engineHTTP, ports.engineSOCKS)
	}
	if cfg == nil {
		return nil, fmt.Errorf("%s: this configuration cannot be built", facts.Engine)
	}
	exit := p.nodes[len(p.nodes)-1]
	facts.SiteNames, facts.recipe = siteNames(exit), p.recipe(session)
	ports.addSourceFetch(p.engine, cfg, exit)
	l.takesTunnels(p.engine, cfg)
	p.tell(func() { noteEngineConfig(p.engine+"-proxy", cfg) })
	engine, err := startEngine(p.engine, cfg, p.engine+"-proxy")
	if err != nil {
		return nil, err
	}
	l.engines = []*engineProc{engine}
	return facts, engine.listening(ctx, within, ports.engineHTTP, ports.engineSOCKS)
}

// openProxy puts the session up around engines that are listening already: the
// counters on the ports programs use, the system proxy, the kill-switch, the
// check.
func (p *connPlan) openProxy(ctx context.Context, cm *connManager, ports proxyPorts, l *leg, facts *sessionFacts) error {
	parts := sessionParts{legs: newLegSwitch(l), counter: l.counter}
	parts.legs.listeners = proxyListeners()
	fwdCtx, fwdCancel := context.WithCancel(context.Background())
	parts.fwdCancel = fwdCancel
	// 127.0.0.1, 0.0.0.0 when "allow LAN" is on, or a custom address together
	// with 127.0.0.1 (see proxyListenHosts).
	for _, host := range proxyListenHosts() {
		_, err := startCountingForwarder(fwdCtx, host, ports.http, parts.legs, "proxy-http")
		if err == nil {
			_, err = startCountingForwarder(fwdCtx, host, ports.socks, parts.legs, "proxy-socks")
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

	session := cm.goesUp(p.proxyState(ports), parts, facts)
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
	if err := verifyCarriesTraffic(ctx, cm, session, ModeProxy, true); err != nil {
		return err
	}
	p.holds(cm, session, parts, "")
	vlog("info", "connected (proxy): %s — HTTP :%d / SOCKS :%d", p.name, ports.http, ports.socks)
	return nil
}

func (p *connPlan) proxyState(ports proxyPorts) ConnState {
	st := p.state(ConnConnected)
	st.HTTPPort, st.SOCKSPort = ports.http, ports.socks
	st.SrcFetchPort, st.SrcFetchLogin = ports.srcFetch, ports.login
	return st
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
