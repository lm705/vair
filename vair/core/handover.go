package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"vair/internal/link"
)

// Another server without a break.
//
// The new server's engine is started beside the one in use and asked whether it
// carries anything. Only then do new connections go to it; the ones that are
// open stay on the old server until they are over (leg.go), or are closed, for
// their programs to open them again on the new one (connPlan.keepOpen). The local
// ports, the system proxy, the tunnel with its routes, the kill-switch stay as
// they are, so there is no moment in which anything could go past the VPN. With
// the tunnel made anew, the seconds between the two are refusals under the
// kill-switch, and without it the user's own address.

// errNewSession is a change of server that takes a connection made from the
// beginning.
var errNewSession = errors.New("not within the current connection")

// errNoAnswer is a server that was tried while another stays in use.
var errNoAnswer = errors.New("the server does not answer")

// keepConnectionsOpen is the user's choice for a server picked by hand.
func keepConnectionsOpen() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.KeepConnections
}

// besideWithin is how long a server may take to answer beside the one in use,
// unless the connections open on that one are kept. After that a server picked by
// hand gets a connection made anew (connPlan.stay), and AUTO tries the next one.
const besideWithin = 5 * time.Second

// legsNow is where the forwarders of the connection lead; nil without them.
func (cm *connManager) legsNow() *legSwitch {
	_, parts := cm.upNow()
	return parts.legs
}

// upNow is the connection as it is, and what it runs on.
func (cm *connManager) upNow() (ConnState, sessionParts) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.state, cm.sessionParts
}

// besideLeg is a new server's part of a connection, running beside the one in
// use and found to answer, before anything goes to it.
type besideLeg struct {
	session  uint64 // the one it was started beside
	leg      *leg
	facts    *sessionFacts
	ports    proxyPorts   // of a proxy session
	legs     *legSwitch   // of that session
	expected *expectation // in a tunnel, which has to let the server out
}

// drop is for one that has not taken over. It ends, unless connections have been
// opened over it meanwhile (legSwitch.offer).
func (b *besideLeg) drop() {
	if b.legs == nil || !b.legs.withdraw(b.leg) {
		b.leg.stop()
	}
	b.release()
}

// release takes the server's address back from the tunnel, unless it is in use
// by now.
func (b *besideLeg) release() {
	if b.expected == nil {
		return
	}
	b.legs.forget(b.expected)
	if err := b.legs.tunnel.lead(b.legs); err != nil {
		vlog("warning", "tunnel: %v", err) // an address too many does no harm, and QUIC is as the server before had it
	}
}

// handOver moves the connection that is up to this server. An error leaves the
// connection as it is, unless it came up and was found to carry nothing: then it
// is down, and the state says so. The caller holds actionMu.
func (p *connPlan) handOver(ctx context.Context, cm *connManager) error {
	was, parts := cm.upNow()
	trying := func(name string) {
		cm.mu.Lock()
		same := cm.state.Session == was.Session && cm.state.Status == ConnConnected
		if same {
			cm.state.Next = name
		}
		cm.mu.Unlock()
		if same {
			state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
		}
	}
	if why := p.unfit(was, parts); why != "" {
		p.dropReady()
		return fmt.Errorf("%w: %s", errNewSession, why)
	}
	if was.NoAnswer && !p.standby {
		p.keepOpen = false // nothing there to keep
	}
	if p.ready == nil {
		trying(p.name)
		defer trying("")
		within, done := ctx, func() {}
		if !p.keepOpen {
			within, done = context.WithTimeout(ctx, besideWithin)
		}
		if was.NoAnswer && p.mode == ModeTUN {
			silentTunnel.Add(1)
			defer silentTunnel.Add(-1)
		}
		err := p.startBeside(within, cm)
		if err != nil && within.Err() != nil && ctx.Err() == nil {
			p.reread()
			if !errors.Is(err, errLookup) {
				err = errNoAnswer
			}
		}
		done()
		if err != nil {
			return err
		}
	}
	return p.moveOver(ctx, cm)
}

// unfit is why the session that is up cannot go on with this server, "" when
// nothing speaks against it.
func (p *connPlan) unfit(was ConnState, parts sessionParts) string {
	switch {
	case was.Status != ConnConnected || was.Checking:
		return "there is no working connection"
	case was.Mode != p.mode:
		return "the mode is another"
	case parts.legs == nil || p.mode == ModeTUN && parts.legs.tunnel == nil:
		return "the tunnel is bound to its server"
	case p.mode == ModeProxy && parts.legs.listeners != proxyListeners():
		return "the local ports have changed"
	case len(p.entries) == 1 && len(was.ChainRaws) == 0 && link.NodeBody(p.entries[0].Raw) == link.NodeBody(was.ConnRaw):
		return "it is the same server"
	}
	return ""
}

// dropReady ends a part that was started for nothing.
func (p *connPlan) dropReady() {
	if p.ready != nil {
		p.ready.drop()
		p.ready = nil
	}
}

// startBeside starts this server's part beside the connection that is up and
// asks it for an answer; p.ready is it. Nothing of the connection changes. An
// error leaves nothing running.
func (p *connPlan) startBeside(ctx context.Context, cm *connManager) error {
	was, parts := cm.upNow()
	if why := p.unfit(was, parts); why != "" {
		return fmt.Errorf("%w: %s", errNewSession, why)
	}
	if err := p.prepare(ctx); err != nil {
		return err
	}
	if p.mode == ModeTUN {
		return p.startBesideTunnel(ctx, was, parts.legs)
	}
	return p.startBesideProxy(ctx, was, parts.legs)
}

func (p *connPlan) startBesideProxy(ctx context.Context, was ConnState, legs *legSwitch) error {
	ports := proxyPorts{http: was.HTTPPort, socks: was.SOCKSPort}
	next, facts, err := p.proxyLeg(ctx, &ports)
	if err != nil {
		return err
	}
	if next.ask == nil {
		next.stop()
		return fmt.Errorf("%w: no free port to ask the server by", errNewSession)
	}
	if err := p.proves(ctx, next, facts.CheckURL); err != nil {
		next.stop()
		return err
	}
	p.ready = &besideLeg{session: was.Session, legs: legs, leg: next, facts: facts, ports: ports}
	return nil
}

func (p *connPlan) startBesideTunnel(ctx context.Context, was ConnState, legs *legSwitch) error {
	servers := p.nodes[0].Dials()
	for _, s := range servers {
		// The block and the routes make exceptions for one in the local network
		// or over IPv6 when the tunnel starts.
		if !publicIPv4(s) {
			return fmt.Errorf("%w: the server is not at a public IPv4 address", errNewSession)
		}
	}
	session, ok := legs.tunnel.fits(p.nodes)
	if !ok {
		return fmt.Errorf("%w: the settings of the tunnel have changed", errNewSession)
	}

	// The new server is let out around the tunnel before anything dials it.
	b := &besideLeg{session: was.Session, legs: legs, expected: legs.expect(servers...)}
	defer func() {
		if p.ready == nil {
			b.release()
		}
	}()
	if err := legs.tunnel.lead(legs); err != nil {
		return fmt.Errorf("%w: %v", errNewSession, err)
	}
	if !pause(ctx, tunnelTakesFiles) {
		return ctx.Err()
	}
	next, err := p.legBehindTUN(ctx, session)
	if err != nil {
		return err
	}
	b.leg, b.facts = next, p.tunFacts(session)
	legs.cameBack(b.expected)
	err = p.proves(ctx, next, b.facts.CheckURL)
	if err != nil && legs.cameBack(b.expected) {
		// It went into the tunnel: the engine has not read the file yet.
		if pause(ctx, time.Second) {
			err = p.proves(ctx, next, b.facts.CheckURL)
		}
		if err != nil && legs.cameBack(b.expected) {
			err = fmt.Errorf("%w: the tunnel takes the new server's connection in", errNewSession)
		}
	}
	if err != nil {
		next.stop()
		return err
	}
	p.ready = b
	return nil
}

// moveOver has the connection go on with p.ready. What it is worth is seen by a
// request through the whole of it. The caller holds actionMu.
func (p *connPlan) moveOver(ctx context.Context, cm *connManager) error {
	b := p.ready
	p.ready = nil
	was, parts := cm.upNow()
	if ctx.Err() != nil || was.Session != b.session || was.Status != ConnConnected {
		b.drop()
		return errOvertaken
	}
	if p.standby {
		p.tellBypass()
	}
	// New connections go to the new server from here on.
	noteSessionEnded(was, parts.counter)
	keepCount(parts.counter)
	left := parts.legs.follow(b.leg)
	parts.counter = b.leg.counter
	b.release()

	var st ConnState
	if p.mode == ModeTUN {
		parts.hopHTTPPort = b.leg.http
		st = p.state(ConnConnected)
		st.TUNIface = was.TUNIface
	} else {
		if !noSystemProxyEnabled() {
			setSystemProxy(b.ports.http)
		}
		st = p.proxyState(b.ports)
	}
	session := cm.goesUp(st, parts, b.facts)
	how := "in place of " + was.EntryName
	// Not before the session has its new number: an engine that ends is the end of
	// the old one (watchSession).
	switch {
	case p.standby:
		since := p.silent
		if since.IsZero() {
			since = time.Now().Add(-relayAbandoned)
		}
		go parts.legs.abandon(left, since)
	case p.keepOpen:
		how = "open connections stay on " + was.EntryName
	default:
		go parts.legs.dropOld("another has been chosen")
	}
	if err := verifyCarriesTraffic(ctx, cm, session, p.mode); err != nil {
		return err
	}
	p.holds(cm, session, parts, was.TUNIface)
	if p.mode == ModeTUN {
		vlog("info", "connected (TUN): %s — %s, %s", p.name, was.TUNIface, how)
	} else {
		vlog("info", "connected (proxy): %s — %s", p.name, how)
	}
	return nil
}

// tunnelTakesFiles is what sing-box needs to read a changed file: a tenth of a
// second, measured.
const tunnelTakesFiles = 400 * time.Millisecond

// proves asks the server for the check address, twice as a new connection is
// asked; a standby once.
func (p *connPlan) proves(ctx context.Context, l *leg, address string) error {
	times := 2
	if p.standby {
		times = 1 // there are others to ask
	}
	for attempt := range times {
		if attempt > 0 {
			pause(ctx, 800*time.Millisecond)
		}
		ok, why := l.answers(ctx, address)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ok {
			return nil
		}
		vlog("info", "%s: check %d/%d failed: %s", p.name, attempt+1, times, why)
	}
	if !p.standby && len(p.nodes) == 1 && serverHasOtherCertificate(ctx, p.entries[0].Raw) {
		return errors.New(noTrafficMessageWith(p.mode, false, false, causeOtherCertificate))
	}
	return errNoAnswer
}

func publicIPv4(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate()
}
