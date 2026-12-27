package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"vair/internal/enginecfg"
	"vair/internal/killswitch"
)

// TUN mode. sing-box owns the adapter and the routing, run by the helper
// service where there is one (tunstart_helper.go) and by the program itself in
// a portable copy.

func (p *connPlan) startTUN(ctx context.Context, cm *connManager) error {
	// A name of its own for every session on Windows: a new adapter never meets
	// one that is still being removed. The sweeps skip the claimed one.
	iface := tunIfaceName()
	claimTUNIface(iface)
	if p.engine == "singbox" {
		// One process has the adapter and the protocol. With no local hop there
		// is nothing to count bytes on, and the window says so.
		session := tunSession()
		relay, err := openDirectUDP(session)
		if err != nil {
			return err
		}
		parts := sessionParts{directUDP: relay}
		cfg := singboxTUNConfig(session, p.nodes, iface)
		if cfg == nil {
			parts.stop()
			return errors.New("sing-box: this configuration cannot be built")
		}
		return p.openTunnel(ctx, cm, iface, cfg, "singbox-tun", parts, tunFacts(session, "sing-box"))
	}
	return p.startHybridTUN(ctx, cm, iface)
}

// startHybridTUN is TUN for what xray carries: sing-box has the adapter and the
// routing, an xray of ours the connection to the server, and a byte counter sits
// between them.
//
// The xray sends everything it receives to the server, and its listeners take
// the per-launch login, whatever the user's own setting for the proxy is
// (Session.XrayBehindTUN). The port open to the LAN is sing-box's. Its own
// connections must not go back into the tunnel: HybridTUN lets the engine out
// by its path and, what carries the weight, the server by its address.
func (p *connPlan) startHybridTUN(ctx context.Context, cm *connManager, iface string) error {
	session := tunSession()
	facts := tunFacts(session, "xray + sing-box")
	l, err := p.xrayBehindTUN(ctx, session)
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
	return p.openTunnel(ctx, cm, iface, cfg, "singbox-hybrid", parts, facts)
}

// xrayBehindTUN starts the xray that has the connection to the server.
func (p *connPlan) xrayBehindTUN(ctx context.Context, session *enginecfg.Session) (*leg, error) {
	httpPort, err := findFreePort()
	if err != nil {
		return nil, errors.New("no free port for the engine")
	}
	socksPort, err := findFreePort()
	if err != nil {
		return nil, errors.New("no free port for the engine")
	}
	cfg := session.XrayBehindTUN(p.nodes, httpPort, socksPort)
	if cfg == nil {
		return nil, errors.New("xray: this configuration cannot be built")
	}
	noteEngineConfig("xray-hybrid", cfg)
	xray, err := startEngine("xray", cfg, "xray-hybrid")
	if err != nil {
		return nil, err
	}
	l := p.newLeg(httpPort, socksPort)
	l.engines = []*engineProc{xray}
	l.ask = func() *http.Transport { return makeSharedTransport(httpPort, proxyAuthUser, proxyAuthPass) }
	if err := xray.listening(ctx, httpPort, xrayStartupTimeout); err != nil {
		l.stop()
		return nil, err
	}
	vlog("info", "hybrid TUN: xray on :%d/%d for %s", httpPort, socksPort, p.nodes[0].Network)
	return l, nil
}

// openTunnel starts the sing-box that has the adapter and puts the session up
// around it. parts is what the session runs on besides; an error takes it down.
func (p *connPlan) openTunnel(ctx context.Context, cm *connManager, iface string, cfg map[string]interface{}, label string, parts sessionParts, facts *sessionFacts) error {
	noteEngineConfig(label, cfg)
	inHelper := tunRunsInHelper()
	if inHelper {
		// The kill-switch's block goes up with the tunnel, in the helper.
		remote, err := startTUNInHelper(cfg, killSwitchEnabled(), p.nodes[0].Dials())
		if errors.Is(err, errServerFiles) {
			// Without them the tunnel is as good, and another server takes
			// another one.
			tunnel := parts.legs.tunnel
			tunnel.dropFiles()
			parts.legs.tunnel, tunnel.session.ServerFiles = nil, ""
			cfg = hybridTUNConfig(tunnel.session, p.nodes, iface, tunnel.port)
			remote, err = startTUNInHelper(cfg, killSwitchEnabled(), p.nodes[0].Dials())
		}
		if err != nil {
			parts.stop()
			return fmt.Errorf("helper: %w", err)
		}
		parts.tunRemote = remote
		if parts.legs != nil && parts.legs.tunnel != nil {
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
			parts.openIPv6 = killswitch.BlockIPv6(iface, policy)
		}
	}

	st := p.state(ConnConnected)
	st.TUNIface = iface
	st.StatsUnavailable = parts.counter == nil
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
	if err := verifyCarriesTraffic(ctx, cm, session, ModeTUN); err != nil {
		return err
	}
	p.holds(cm, session, parts, iface)
	vlog("info", "connected (TUN): %s — %s", p.name, iface)
	return nil
}
