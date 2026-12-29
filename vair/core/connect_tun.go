package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"vair/internal/enginecfg"
	"vair/internal/killswitch"
)

// TUN mode. One sing-box owns the adapter and the routing, run by the helper
// service where there is one (tunstart_helper.go) and by the program itself in
// a portable copy. The connection to the server is another engine's, xray or a
// second sing-box, and a byte counter sits between them.
//
// That engine sends everything it receives to the server, and its listeners take
// the per-launch login, whatever the user's own setting for the proxy is
// (Session.BehindTUN). The port open to the LAN is the tunnel's. Its own
// connection must not go back into the tunnel: HybridTUN lets the engines out by
// their path and, what carries the weight, the server by its address.

func (p *connPlan) startTUN(ctx context.Context, cm *connManager) error {
	// A name of its own for every session on Windows: a new adapter never meets
	// one that is still being removed. The sweeps skip the claimed one.
	iface := tunIfaceName()
	claimTUNIface(iface)
	session := tunSession()
	facts := p.tunFacts(session)
	l, err := p.legBehindTUN(ctx, session)
	if err != nil {
		return err
	}
	parts := sessionParts{legs: newLegSwitch(l), hopHTTPPort: l.http, counter: l.counter}
	fwdCtx, fwdCancel := context.WithCancel(context.Background())
	parts.fwdCancel = fwdCancel
	counted, err := startCountingForwarder(fwdCtx, "127.0.0.1", 0, parts.legs, relayLabelTUN)
	if err != nil {
		parts.stop()
		return fmt.Errorf("tun counter: %w", err)
	}
	if parts.directUDP, err = openDirectUDP(session); err != nil {
		parts.stop()
		return err
	}
	tunnel := newTunnelShape(session, iface, counted, p.nodes)
	cfg := hybridTUNConfig(session, p.nodes, iface, counted)
	if tunnel != nil {
		tunnel.builtAs(cfg)
		parts.legs.tunnel = tunnel
	}
	return p.openTunnel(ctx, cm, iface, cfg, parts, facts)
}

func (p *connPlan) tunFacts(session *enginecfg.Session) *sessionFacts {
	facts := tunFacts(session, p.engineNames(true))
	facts.recipe = p.recipe(session)
	return facts
}

// legBehindTUN starts what has the connection to the server: an engine, or the
// two of a chain that needs both.
func (p *connPlan) legBehindTUN(ctx context.Context, session *enginecfg.Session) (*leg, error) {
	start := p.startServer
	if p.exit != nil {
		start = p.startExitServer
	} else if len(p.halves) == 2 {
		start = p.startChainServer
	}
	return p.legOfHop(ctx, session, start)
}

// legOfHop is a leg whose engines take the login of the hop. start starts them; the
// last port is for the one between two halves.
func (p *connPlan) legOfHop(ctx context.Context, session *enginecfg.Session, start func(context.Context, *enginecfg.Session, *leg, int) error) (*leg, error) {
	var ports [3]int
	for i := range ports {
		var err error
		if ports[i], err = findFreePort(); err != nil {
			return nil, errors.New("no free port for the engine")
		}
	}
	l := p.newLeg(ports[0], ports[1])
	l.ask = func() *http.Transport { return makeSharedTransport(l.http, proxyAuthUser, proxyAuthPass) }
	if err := start(ctx, session, l, ports[2]); err != nil {
		l.stop()
		return nil, err
	}
	return l, nil
}

func (p *connPlan) startServer(ctx context.Context, session *enginecfg.Session, l *leg, _ int) error {
	cfg := p.serverConfig(session, l.http, l.socks)
	if cfg == nil {
		return fmt.Errorf("%s: this configuration cannot be built", p.engine)
	}
	label, within := p.engine+"-server", xrayStartupTimeout
	if p.engine == "singbox" {
		within = singboxConnTimeout
	}
	l.takesTunnels(p.engine, cfg)
	p.tell(func() { noteEngineConfig(label, cfg) })
	engine, err := startServerEngine(p.engine, cfg, label)
	if err != nil {
		return err
	}
	l.engines = []*engineProc{engine}
	if err := engine.listening(ctx, within, l.http, l.socks); err != nil {
		return err
	}
	p.tell(func() { vlog("info", "%s on :%d/%d for %s", engine.name, l.http, l.socks, p.nodes[0].Network) })
	return nil
}

func (p *connPlan) serverConfig(session *enginecfg.Session, http, socks int) map[string]interface{} {
	if p.exit != nil {
		return session.RoadEngine(p.engine, p.road, http, socks)
	}
	return session.BehindTUN(p.engine, p.nodes, http, socks)
}

func (p *connPlan) chainConfigs(session *enginecfg.Session, http, socks, bridge int) (up, down map[string]interface{}) {
	if p.exit != nil {
		return session.RoadEngines(p.halves[0], p.halves[1], http, socks, bridge)
	}
	return session.ChainBehindTUN(p.halves[0], p.halves[1], http, socks, bridge)
}

func (p *connPlan) startChainServer(ctx context.Context, session *enginecfg.Session, l *leg, bridge int) error {
	up, down := p.chainConfigs(session, l.http, l.socks, bridge)
	if up == nil || down == nil {
		return errors.New("chain: this chain cannot be built")
	}
	l.takesTunnels(p.halves[1].Engine, down)
	return p.startHalves(ctx, l, up, down, bridge, startServerEngine)
}

// openTunnel starts the sing-box that has the adapter and puts the session up
// around it. parts is what the session runs on besides; an error takes it down.
func (p *connPlan) openTunnel(ctx context.Context, cm *connManager, iface string, cfg map[string]interface{}, parts sessionParts, facts *sessionFacts) error {
	const label = "singbox-tun"
	noteEngineConfig(label, cfg)
	inHelper := tunRunsInHelper()
	if inHelper {
		// The kill-switch's block goes up with the tunnel, in the helper.
		remote, err := startTUNInHelper(cfg, killSwitchEnabled(), p.nodes[0].Dials(), facts)
		if errors.Is(err, errServerFiles) {
			// Without them the tunnel is as good, and another server takes
			// another one.
			tunnel := parts.legs.tunnel
			tunnel.dropFiles()
			parts.legs.tunnel, tunnel.session.ServerFiles = nil, ""
			cfg = hybridTUNConfig(tunnel.session, p.nodes, iface, tunnel.port)
			remote, err = startTUNInHelper(cfg, killSwitchEnabled(), p.nodes[0].Dials(), facts)
		}
		if err != nil {
			parts.stop()
			return fmt.Errorf("helper: %w", err)
		}
		parts.tunRemote = remote
		if parts.legs.tunnel != nil {
			parts.legs.tunnel.runsInHelper(remote)
		}
	} else {
		// The kill-switch's block before the engine, not after it: see
		// engageStartBlock. Undone only if the engine does not start; the
		// tunnel's block replaces it below.
		undoStartBlock := engageStartBlock()
		engine, err := startEngine("singbox", cfg, label)
		if err == nil {
			parts.tunnel = engine
			err = engine.survives(tunStartupTimeout)
		}
		if err != nil {
			parts.stop()
			undoStartBlock()
			return err
		}
		if ipv6Mode() == enginecfg.IPv6Blocked {
			policy := currentBlockPolicy()
			policy.Servers = serverIPsToAllow(cfg, p.nodes[0].Dials())
			parts.openIPv6, err = killswitch.BlockIPv6(iface, policy)
			if err != nil {
				facts.gaps = gapsWith(facts.gaps, gapIPv6, err.Error())
			}
		}
	}

	st := p.state(ConnConnected)
	st.TUNIface = iface
	session := cm.goesUp(st, parts, facts)
	// The block goes on BEFORE the tunnel is put to the question, not after.
	// The check can end the session, and a session ended without the block is a
	// machine back on its ordinary connection with its own address — which is
	// the one thing this setting exists to prevent. Engaging first means a
	// tunnel that turns out to carry nothing leaves the traffic stopped, and the
	// error says so.
	//
	// Two blocks: the tunnel's, which stops everything outside the tunnel for
	// as long as it is up (strict_route alone stops only DNS — see
	// killswitch.EngageTunnel), and the persistent one, which outlives it.
	if !inHelper {
		// The engine's inbound door, for the stacks that terminate connections in
		// the operating system. Here rather than at start-up: the rule names the
		// adapter, and the adapter does not exist until the engine has made it.
		if engineNeedsFirewallRule() {
			ensureEngineFirewallRule(iface)
		}
		engageTunnelBlock(iface)
	}
	engagePersistentKillSwitch(iface)
	dropBlockNobodyWants(ModeTUN)
	if err := verifyCarriesTraffic(ctx, cm, session, ModeTUN, true); err != nil {
		return err
	}
	p.holds(cm, session, parts, iface)
	vlog("info", "connected (TUN): %s — %s", p.name, iface)
	return nil
}
