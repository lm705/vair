package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"vair/internal/enginecfg"
	"vair/internal/link"
)

// Another server without a break.
//
// The new server's engine is started beside the one in use and asked whether it
// carries anything. Only then do new connections go to it, or, to one picked by
// hand, for as long as it may take to answer (connPlan.ahead); the ones that are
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

// aheadFor is how long new connections wait for a server that has not answered yet,
// before they are asked of the one in use as well (legSwitch.ahead). One that works
// answers in four or five round trips.
const aheadFor = time.Second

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
	// road is set where only the way to the exit changes: leg are the servers before
	// it then (connect_exit.go).
	road *road
}

// drop is for one that has not taken over. It ends, unless connections have been
// opened over it meanwhile (legSwitch.offer).
func (b *besideLeg) drop() {
	if b.road != nil {
		b.road.withdraw(b.leg)
	}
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
	if p.sameExit(parts.legs) != nil {
		p.keepOpen, p.stay = true, true // none of them is touched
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
	case !p.standby && len(p.entries) == 1 && len(was.ChainRaws) == 0 &&
		sameServer(p.entries[0].Raw, was.ConnRaw) && sameServer(p.fixed, was.ExitRaw):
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
	r := p.sameExit(parts.legs)
	if err := p.prepare(ctx); err != nil {
		return err
	}
	if r != nil {
		err := p.startBesideRoad(ctx, was, parts.legs, r)
		if err == nil || !errors.Is(err, errExitSilent) && !errors.Is(err, errOtherSettings) {
			return err
		}
		vlog("info", "%s: %v — the exit is connected anew", p.name, err)
	}
	start := p.startBesideProxy
	if p.mode == ModeTUN {
		start = p.startBesideTunnel
	}
	err := start(ctx, was, parts.legs)
	if err == nil && r != nil {
		exitStays.Store(link.NodeBody(p.exit.Raw), true)
	}
	return err
}

func (p *connPlan) startBesideProxy(ctx context.Context, was ConnState, legs *legSwitch) error {
	ports := proxyPorts{http: was.HTTPPort, socks: was.SOCKSPort}
	var next *leg
	var facts *sessionFacts
	if s := p.takeSpare(ctx, p.spareSession(legs), false); s != nil {
		next, facts = s.leg, s.facts
		s.ports.http, s.ports.socks = ports.http, ports.socks
		ports = s.ports
	} else {
		var err error
		if next, facts, err = p.proxyLeg(ctx, &ports); err != nil {
			return err
		}
	}
	if next.ask == nil {
		next.stop()
		return fmt.Errorf("%w: no free port to ask the server by", errNewSession)
	}
	if err := p.tries(ctx, was, legs, next, facts.CheckURL); err != nil {
		legs.giveUp(next)
		return err
	}
	p.ready = &besideLeg{session: was.Session, legs: legs, leg: next, facts: facts, ports: ports}
	return nil
}

// letOut has the tunnel let the new server out before anything dials it, which may be
// done once taken has returned nil. session is what its engine is built from.
func (p *connPlan) letOut(ctx context.Context, legs *legSwitch, b *besideLeg) (session *enginecfg.Session, taken func() error, err error) {
	servers := p.nodes[0].Dials()
	for _, s := range servers {
		// The block and the routes make exceptions for one in the local network
		// or over IPv6 when the tunnel starts.
		if !publicIPv4(s) {
			return nil, nil, fmt.Errorf("%w: the server is not at a public IPv4 address", errNewSession)
		}
	}
	session, ok := legs.tunnel.fits(p.nodes)
	if !ok {
		return nil, nil, fmt.Errorf("%w: the settings of the tunnel have changed", errNewSession)
	}
	b.expected = legs.expect(servers...)
	if err := legs.tunnel.lead(legs); err != nil {
		err = fmt.Errorf("%w: %v", errNewSession, err)
		b.release()
		return nil, nil, err
	}
	written := time.Now()
	taken = func() error {
		if !pause(ctx, tunnelTakesFiles-time.Since(written)) {
			return ctx.Err()
		}
		return nil
	}
	starts := p.nodes
	if b.road != nil {
		starts = p.road
	}
	if dialsUnasked(starts) {
		if err := taken(); err != nil {
			b.release()
			return nil, nil, err
		}
	}
	return session, taken, nil
}

// dialsUnasked reports whether an engine of these servers may speak to them before
// anything goes through it: WireGuard keeps its session up by itself, and what a
// configuration written by hand does nobody knows.
func dialsUnasked(nodes []*link.Node) bool {
	return slices.ContainsFunc(nodes, func(n *link.Node) bool {
		return n.Kind == link.KindWireGuard || n.Kind == link.KindJSON
	})
}

func (p *connPlan) startBesideTunnel(ctx context.Context, was ConnState, legs *legSwitch) error {
	b := &besideLeg{session: was.Session, legs: legs}
	session, taken, err := p.letOut(ctx, legs, b)
	if err != nil {
		return err
	}
	defer func() {
		if p.ready == nil {
			b.release()
		}
	}()
	var next *leg
	if s := p.takeSpare(ctx, session, false); s != nil {
		next = s.leg
	} else if next, err = p.legBehindTUN(ctx, session); err != nil {
		return err
	}
	b.leg, b.facts = next, p.tunFacts(session)
	if err = taken(); err != nil {
		next.stop()
		return err
	}
	legs.cameBack(b.expected)
	err = p.tries(ctx, was, legs, next, b.facts.CheckURL)
	if err != nil && legs.cameBack(b.expected) {
		// It went into the tunnel: the engine has not read the file yet.
		if pause(ctx, time.Second) {
			err = p.proves(ctx, next, b.facts.CheckURL, nil)
		}
		if err != nil && legs.cameBack(b.expected) {
			err = fmt.Errorf("%w: the tunnel takes the new server's connection in", errNewSession)
		}
	}
	if err != nil {
		legs.giveUp(next)
		return err
	}
	p.ready = b
	return nil
}

// tries is proves, with new connections going to the server already where it has been
// picked by hand (legSwitch.ahead). After an error the caller gives next up.
func (p *connPlan) tries(ctx context.Context, was ConnState, legs *legSwitch, next *leg, address string) error {
	if !p.ahead {
		return p.proves(ctx, next, address, nil)
	}
	left := legs.present()
	legs.ahead(next)
	if !p.keepOpen {
		legs.lay(left, next)
	}
	if was.NoAnswer {
		return p.proves(ctx, next, address, nil) // there is nothing to go back to
	}
	back := func() { legs.back(next, false) }
	late := time.AfterFunc(aheadFor, back)
	defer late.Stop()
	return p.proves(ctx, next, address, back)
}

// giveUp is for a server that has not answered. What has been opened over it goes to
// the one in use; it is kept for as long as something has had an answer there, in
// proxy mode a site that goes around the VPN.
func (s *legSwitch) giveUp(l *leg) {
	s.back(l, true)
	if !s.withdraw(l) {
		l.stop()
	}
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
	var left *leg
	var leaveRoad func()
	if b.road != nil {
		leaveRoad = b.takeRoad(p.nodes)
		parts.counter.begin()
	} else {
		left = parts.legs.follow(b.leg)
		parts.counter = b.leg.counter
	}
	b.release()

	var st ConnState
	if p.mode == ModeTUN {
		if b.road == nil {
			parts.hopHTTPPort = b.leg.http
		}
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
	case b.road != nil:
		how = "the exit stays, reached over " + b.leg.name
		go leaveRoad()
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
	if b.road != nil {
		// The exit has answered over it, and that is all that has changed.
		cm.passed(session, p.mode, 0)
	} else if err := verifyCarriesTraffic(ctx, cm, session, p.mode, false); err != nil {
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
// second, measured, and as much again for a slower computer. One that needs longer
// is noticed (legSwitch.cameBack).
const tunnelTakesFiles = 200 * time.Millisecond

// proves asks the server for the check address, twice as a new connection is
// asked; a standby once. failed, when there is one, is called after the first of the
// two.
func (p *connPlan) proves(ctx context.Context, l *leg, address string, failed func()) error {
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
		if failed != nil {
			failed()
		}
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
