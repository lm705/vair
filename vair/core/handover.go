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
// open stay on the old server until they are over (leg.go). The local ports, the
// system proxy, the tunnel with its routes, the kill-switch stay as they are, so
// there is no moment in which anything could go past the VPN. A server that does
// not answer changes nothing: the connection that is up stays.

// errNewSession is a change of server that takes a connection made from the
// beginning.
var errNewSession = errors.New("the open connections cannot be kept")

// errNoAnswer is a server that was tried while another stays in use.
var errNoAnswer = errors.New("the server does not answer")

// keepConnectionsOpen is the user's choice for a server picked by hand.
func keepConnectionsOpen() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.KeepConnections
}

// handOver moves the connection that is up to this server. An error leaves the
// connection as it is, unless it came up and was found to carry nothing: then it
// is down, and the state says so. The caller holds actionMu.
func (p *connPlan) handOver(ctx context.Context, cm *connManager) error {
	cm.mu.Lock()
	was, parts := cm.state, cm.sessionParts
	cm.mu.Unlock()
	if why := p.unfit(was, parts); why != "" {
		return fmt.Errorf("%w: %s", errNewSession, why)
	}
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
	trying(p.name)
	defer trying("")
	if err := p.prepare(ctx); err != nil {
		return err
	}
	if p.mode == ModeTUN {
		return p.handOverTunnel(ctx, cm, was, parts)
	}
	return p.handOverProxy(ctx, cm, was, parts)
}

// unfit is why the session that is up cannot go on with this server, "" when
// nothing speaks against it.
func (p *connPlan) unfit(was ConnState, parts sessionParts) string {
	switch {
	case was.Status != ConnConnected || was.Checking || was.NoAnswer:
		return "there is no working connection"
	case was.Mode != p.mode:
		return "the mode is another"
	case parts.legs == nil || p.mode == ModeTUN && (p.engine == "singbox" || parts.legs.tunnel == nil):
		return "the tunnel is bound to its server"
	case p.mode == ModeProxy && parts.legs.listeners != proxyListeners():
		return "the local ports have changed"
	case len(p.entries) == 1 && len(was.ChainRaws) == 0 && link.NodeBody(p.entries[0].Raw) == link.NodeBody(was.ConnRaw):
		return "it is the same server"
	}
	return ""
}

func (p *connPlan) handOverProxy(ctx context.Context, cm *connManager, was ConnState, parts sessionParts) error {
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
	p.takeOver(&parts, was, next)
	if !noSystemProxyEnabled() {
		setSystemProxy(ports.http)
	}
	session := cm.goesUp(p.proxyState(ports), parts, facts)
	if err := verifyCarriesTraffic(ctx, cm, session, ModeProxy); err != nil {
		return err
	}
	p.holds(cm, session, parts, "")
	vlog("info", "connected (proxy): %s — open connections stay on %s", p.name, was.EntryName)
	return nil
}

func (p *connPlan) handOverTunnel(ctx context.Context, cm *connManager, was ConnState, parts sessionParts) error {
	servers := p.nodes[0].Dials()
	for _, s := range servers {
		// The block and the routes make exceptions for one in the local network
		// or over IPv6 when the tunnel starts.
		if !publicIPv4(s) {
			return fmt.Errorf("%w: the server is not at a public IPv4 address", errNewSession)
		}
	}
	legs, tunnel := parts.legs, parts.legs.tunnel
	session, ok := tunnel.fits(p.nodes)
	if !ok {
		return fmt.Errorf("%w: the settings of the tunnel have changed", errNewSession)
	}

	// The new server is let out around the tunnel before anything dials it.
	legs.expect(servers...)
	taken := false
	defer func() {
		if !taken {
			legs.expect()
			tunnel.lead(legs) //nolint:errcheck // an address too many does no harm
		}
	}()
	if err := tunnel.lead(legs); err != nil {
		return fmt.Errorf("%w: %v", errNewSession, err)
	}
	if !pause(ctx, tunnelTakesFiles) {
		return ctx.Err()
	}
	next, err := p.xrayBehindTUN(ctx, session)
	if err != nil {
		return err
	}
	facts := tunFacts(session, "xray + sing-box")
	legs.expect(servers...)
	err = p.proves(ctx, next, facts.CheckURL)
	if err != nil && legs.expect(servers...) {
		// It went into the tunnel: the engine has not read the file yet.
		if pause(ctx, time.Second) {
			err = p.proves(ctx, next, facts.CheckURL)
		}
		if err != nil && legs.expect(servers...) {
			err = fmt.Errorf("%w: the tunnel takes the new server's connection in", errNewSession)
		}
	}
	if err != nil {
		next.stop()
		return err
	}
	p.takeOver(&parts, was, next)
	taken = true
	parts.hopHTTPPort = next.http
	if err := tunnel.lead(legs); err != nil {
		vlog("warning", "tunnel: %v", err) // QUIC as the server before had it
	}
	st := p.state(ConnConnected)
	st.TUNIface = was.TUNIface
	number := cm.goesUp(st, parts, facts)
	if err := verifyCarriesTraffic(ctx, cm, number, ModeTUN); err != nil {
		return err
	}
	p.holds(cm, number, parts, was.TUNIface)
	vlog("info", "connected (TUN): %s — %s, open connections stay on %s", p.name, was.TUNIface, was.EntryName)
	return nil
}

// tunnelTakesFiles is what sing-box needs to read a changed file: a tenth of a
// second, measured.
const tunnelTakesFiles = 400 * time.Millisecond

// takeOver has new connections go to next and closes the books of the session
// that was.
func (p *connPlan) takeOver(parts *sessionParts, was ConnState, next *leg) {
	noteSessionEnded(was, parts.counter)
	keepCount(parts.counter)
	parts.legs.follow(next)
	parts.counter = next.counter
}

// proves asks the server for the check address, twice as a new connection is
// asked.
func (p *connPlan) proves(ctx context.Context, l *leg, address string) error {
	for attempt := range 2 {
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
		vlog("info", "%s: check %d/2 failed: %s", p.name, attempt+1, why)
	}
	if len(p.nodes) == 1 && serverHasOtherCertificate(ctx, p.entries[0].Raw) {
		return errors.New(noTrafficMessageWith(p.mode, false, false, causeOtherCertificate))
	}
	return errNoAnswer
}

func publicIPv4(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate()
}
