package core

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"vair/internal/enginecfg"
)

// An engine that waits for a click.
//
// An engine takes 50 to 150 ms to start, and the pointer comes to rest on a button
// sooner than that before it is pressed. So the engine of the row under the pointer
// is started then, and a click finds it running.
//
// Nothing leaves the computer for a server that has not been chosen. An engine speaks
// to its server when a connection goes through it, and one that may do so by itself is
// not started (dialsUnasked), nor one whose server's name would have to be looked up
// first.

// spareLeg is such an engine.
type spareLeg struct {
	key    string // what it is good for (connPlan.spareKey)
	cancel context.CancelFunc
	end    *time.Timer

	done   chan struct{} // closed when what follows is set
	leg    *leg          // nil when it has not started
	facts  *sessionFacts // of a proxy session, as ports
	ports  proxyPorts
	untold []func()
}

var spare struct {
	sync.Mutex
	now *spareLeg
}

// spareWaits is how long it waits for the click.
const spareWaits = 15 * time.Second

// PrepareConnect is told of the row whose connect button the pointer rests on.
func PrepareConnect(idx int, raw, mode string) {
	if cs := state.conn.snap(); cs.Status != ConnConnected || cs.Mode != connMode(mode) {
		return
	}
	tab := TableTab()
	entry, ok := entryFor(tab, idx, raw)
	if !ok {
		return
	}
	go func() {
		if p, why := planConnection([]*ConfigEntry{entry}, tab, connMode(mode)); why == "" {
			p.startSpare(state.conn)
		}
	}()
}

// startSpare starts the engine this connection would take beside the one that is up.
func (p *connPlan) startSpare(cm *connManager) {
	was, parts := cm.upNow()
	if p.unfit(was, parts) != "" {
		return
	}
	starts, road := p.nodes, p.sameExit(parts.legs) != nil
	if road {
		starts = p.road
	} else if p.exit != nil {
		return // its name is asked for over the servers before it
	}
	ctx, cancel := context.WithTimeout(context.Background(), spareWaits)
	if dialsUnasked(starts) || nameLookup(knownServerIP).resolveAll(ctx, starts...) != nil {
		cancel()
		return
	}
	session := p.spareSession(parts.legs)
	if session == nil {
		cancel()
		return
	}
	s := &spareLeg{key: p.spareKey(session, road), cancel: cancel, done: make(chan struct{})}
	spare.Lock()
	before := spare.now
	if before != nil && before.key == s.key && before.end.Reset(spareWaits) {
		spare.Unlock()
		cancel()
		return
	}
	spare.now = s
	s.end = time.AfterFunc(spareWaits, func() { dropSpare(s) })
	spare.Unlock()
	if before != nil {
		before.drop()
	}

	defer close(s.done)
	p.later = &s.untold
	defer func() { p.later = nil }()
	var err error
	switch {
	case road:
		s.leg, err = p.roadLeg(ctx, session)
	case p.mode == ModeTUN:
		s.leg, err = p.legBehindTUN(ctx, session)
	default:
		s.leg, s.facts, err = p.proxyLeg(ctx, &s.ports)
	}
	if err != nil && ctx.Err() == nil {
		vlog("info", "%s: its engine does not start in advance: %v", p.name, err)
	}
}

// spareSession is what the engine is built from; nil when the tunnel would not go on
// with it.
func (p *connPlan) spareSession(legs *legSwitch) *enginecfg.Session {
	switch {
	case p.mode == ModeTUN:
		if session, ok := legs.tunnel.fits(p.nodes); ok {
			return session
		}
		return nil
	case p.exit != nil:
		return proxySession(enginecfg.EngineForNode(p.exit))
	case len(p.halves) == 2:
		return proxySession(p.halves[1].Engine)
	}
	return proxySession(p.engine)
}

func (p *connPlan) spareKey(session *enginecfg.Session, road bool) string {
	comparing.Lock()
	defer comparing.Unlock()
	comparing.quiet.Store(true)
	defer comparing.quiet.Store(false)
	key := p.recipe(session).key(*session)
	if road && key != "" {
		return "road " + key
	}
	return key
}

// takeSpare is the engine for this connection, if it has been started; nil otherwise.
// Any other is ended.
func (p *connPlan) takeSpare(ctx context.Context, session *enginecfg.Session, road bool) *spareLeg {
	spare.Lock()
	s := spare.now
	spare.now = nil
	spare.Unlock()
	if s == nil {
		return nil
	}
	s.end.Stop()
	if s.key == "" || s.key != p.spareKey(session, road) {
		go s.drop()
		return nil
	}
	select {
	case <-s.done:
	case <-ctx.Done():
	}
	if ctx.Err() != nil || s.leg == nil || s.leg.stopped() {
		go s.drop()
		return nil
	}
	s.cancel()
	for _, tell := range s.untold {
		tell()
	}
	return s
}

// dropSpare ends the engine that waits, or s if it still does; s nil is whichever.
func dropSpare(s *spareLeg) {
	spare.Lock()
	if s == nil {
		s = spare.now
	}
	mine := s != nil && spare.now == s
	if mine {
		spare.now = nil
	}
	spare.Unlock()
	if mine {
		s.end.Stop()
		s.drop()
	}
}

func (s *spareLeg) drop() {
	s.cancel()
	<-s.done
	if s.leg != nil {
		s.leg.stop()
	}
}

// tell is for what is said of a connection that is being made: at once, or when the
// engine started in advance is used.
func (p *connPlan) tell(f func()) {
	if p.later != nil {
		*p.later = append(*p.later, f)
	} else {
		f()
	}
}

// knownServerIP is lookupServerIP without a question to anybody.
func knownServerIP(_ context.Context, host string) ([]net.IP, error) {
	serverIPCache.Lock()
	defer serverIPCache.Unlock()
	if c, ok := serverIPCache.m[strings.ToLower(host)]; ok && time.Since(c.at) < serverIPKept {
		return c.ips, nil
	}
	return nil, errLookup
}

// soonServerIP is lookupServerIP for a server the user waits for. An address that was
// right within the hour is taken at once, and asked for anew beside: should it have
// changed, the server does not answer, and the next attempt has the new one.
func soonServerIP(ctx context.Context, host string) ([]net.IP, error) {
	serverIPCache.Lock()
	c, ok := serverIPCache.m[strings.ToLower(host)]
	serverIPCache.Unlock()
	if !ok || time.Since(c.at) > time.Hour || len(c.ips) == 0 {
		return lookupServerIP(ctx, host)
	}
	if time.Since(c.at) > serverIPCacheTTL {
		go func() {
			ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
			lookupServerIP(ctx, host) //nolint:errcheck // the old one is in use
		}()
	}
	return c.ips, nil
}
