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
func (p *connPlan) startSplitChain(ctx context.Context, l *leg, ports *proxyPorts) (*sessionFacts, error) {
	bridge, err := findFreePort()
	if err != nil {
		return nil, errors.New("no free port for the chain")
	}
	up, down := p.halves[0], p.halves[1]
	session := proxySession(down.Engine) // the half with the user's routing
	if l.directUDP, err = openDirectUDP(session); err != nil {
		return nil, err
	}
	facts := captureSessionFacts("xray + sing-box")
	upCfg := session.ChainUpstream(up, bridge)
	downCfg := session.ChainDownstream(down, ports.engineHTTP, ports.engineSOCKS, bridge)
	if upCfg == nil || downCfg == nil {
		return nil, errors.New("chain: this chain cannot be built")
	}
	exit := p.nodes[len(p.nodes)-1]
	facts.SiteNames, facts.recipe = siteNames(exit), p.recipe(session)
	l.takesTunnels(down.Engine, downCfg)
	ports.addSourceFetch(down.Engine, downCfg, exit)

	if err := p.startHalves(ctx, l, upCfg, downCfg, bridge, startEngine); err != nil {
		return nil, err
	}
	return facts, nil
}

// startHalves starts the engines of the two halves for l, the first listening on
// bridge before the second is pointed at it.
func (p *connPlan) startHalves(ctx context.Context, l *leg, upCfg, downCfg map[string]interface{}, bridge int,
	start func(engine string, cfg map[string]interface{}, label string) (*engineProc, error)) error {
	up, down := p.halves[0], p.halves[1]
	for _, half := range []struct {
		what, engine, label string
		cfg                 map[string]interface{}
		ports               []int
	}{
		{"first half", up.Engine, "chain-up", upCfg, []int{bridge}},
		{"second half", down.Engine, "chain-down", downCfg, []int{l.http, l.socks}},
	} {
		p.tell(func() { noteEngineConfig(half.label, half.cfg) })
		engine, err := start(half.engine, half.cfg, half.label)
		if err == nil {
			l.engines = append(l.engines, engine)
			err = engine.listening(ctx, singboxConnTimeout, half.ports...)
		}
		if err != nil {
			return fmt.Errorf("chain (%s): %w", half.what, err)
		}
	}
	p.tell(func() {
		vlog("info", "chain: %s carries %d hop(s), %s carries %d — joined on 127.0.0.1:%d",
			up.Engine, len(up.Nodes), down.Engine, len(down.Nodes), bridge)
	})
	return nil
}
