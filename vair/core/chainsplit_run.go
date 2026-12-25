package core

import (
	"context"
	"errors"
	"fmt"
)

// startSplitChain runs a chain that needs both engines.
//
// Two processes, joined by a local port: the upstream half listens on it and
// carries the hops nearest the user's machine, the downstream half dials its
// first hop through it and has the ports the byte counters stand in front of.
// Which half is which follows the chain's own order — hop 0 is what this
// machine dials first.
func (p *connPlan) startSplitChain(ctx context.Context, cm *connManager) error {
	ports, err := claimSessionPorts()
	if err != nil {
		return err
	}
	bridge, err := findFreePort()
	if err != nil {
		return errors.New("no free port for the chain")
	}
	up, down := p.halves[0], p.halves[1]
	session := proxySession(down.Engine) // the half with the user's routing
	var parts sessionParts
	if parts.directUDP, err = openDirectUDP(session); err != nil {
		return err
	}
	facts := captureSessionFacts("xray + sing-box")
	upCfg := session.ChainUpstream(up, bridge)
	downCfg := session.ChainDownstream(down, ports.engineHTTP, ports.engineSOCKS, bridge)
	if upCfg == nil || downCfg == nil {
		parts.stop()
		return errors.New("chain: this chain cannot be built")
	}
	exit := p.nodes[len(p.nodes)-1]
	facts.SiteNames = siteNames(exit)
	ports.addSourceFetch(down.Engine, downCfg, exit)

	// The first half listens before the second is pointed at it.
	for _, half := range []struct {
		what, engine, label string
		cfg                 map[string]interface{}
		port                int
	}{
		{"first half", up.Engine, "chain-up", upCfg, bridge},
		{"second half", down.Engine, "chain-down", downCfg, ports.engineHTTP},
	} {
		noteEngineConfig(half.label, half.cfg)
		engine, err := startEngine(half.engine, half.cfg, half.label)
		if err == nil {
			parts.engines = append(parts.engines, engine)
			err = engine.listening(ctx, half.port, singboxConnTimeout)
		}
		if err != nil {
			parts.stop()
			return fmt.Errorf("chain (%s): %w", half.what, err)
		}
	}
	vlog("info", "chain: %s carries %d hop(s), %s carries %d — joined on 127.0.0.1:%d",
		up.Engine, len(up.Nodes), down.Engine, len(down.Nodes), bridge)
	return p.openProxy(ctx, cm, ports, parts, facts)
}
