package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"vair/internal/dpi"
	"vair/internal/enginecfg"
	"vair/internal/link"
	"vair/internal/netprobe"
)

// Starting a connection, whoever asks for it: the window, AUTO, a restore. A
// connection is planned first (planConnection) — everything that can refuse it
// without the network is asked while the running one is still up — and then
// made (connPlan.connect). connect_proxy.go and connect_tun.go are the two
// modes.

// connPlan is a connection that can be made: one configuration, or the hops of
// a chain in order, the entry first.
type connPlan struct {
	entries []*ConfigEntry
	nodes   []*link.Node // entries, read; nodes[0] is dialled from this machine
	name    string       // what the connection bar shows
	tab     string
	mode    ConnMode
	engine  string                   // "xray" or "singbox"; "" when it takes both
	halves  []enginecfg.ChainSegment // the two halves of a chain that takes both

	// With an engine of its own for the last server, that is exit, and road are the
	// ones before it, which engine and halves are of then (connect_exit.go). fixed is
	// the link of the permanent exit when it has been added to entries.
	road  []*link.Node
	exit  *link.Node
	fixed string

	// inPlace has this server take the place of the one in use within the
	// connection that is up, where that can be done (handOver). keepOpen leaves the
	// connections that are open then on the server they began on; the others end
	// once this one has answered.
	inPlace, keepOpen bool
	// ahead has new connections go to it at once, before it has answered
	// (legSwitch.ahead).
	ahead bool
	// stay has the connection that is up go on when this server does not answer,
	// and kept is why it did.
	stay bool
	kept error

	// again is the connection that is up made once more (Reconnect), and forAuto
	// that it was AUTO's, and is to be so after it.
	again, forAuto bool

	// standby is a server tried on the program's own account, while another is
	// in use: found with others, and perhaps never moved to (standby.go).
	standby bool
	// silent is when the server it replaces was asked what it has not answered; zero:
	// it did answer, with a refusal.
	silent time.Time
	// later has what is to be said of an engine started in advance (spareLeg).
	later *[]func()

	// ready is its part of the connection once it runs and has answered.
	ready *besideLeg
}

// planConnection reads the configurations and picks the engine for them. why is
// the reason they cannot be connected in this mode; nothing has been touched
// then, and a connection that is up goes on.
func planConnection(entries []*ConfigEntry, tab string, mode ConnMode) (p *connPlan, why string) {
	if len(entries) == 0 {
		return nil, configGone
	}
	if mode == ModeTUN {
		// What TUN needs before it can start is the platform's question: rights
		// or the service on Windows, always the helper on Linux.
		if why := tunPreconditionError(); why != "" {
			return nil, why
		}
	}
	p = &connPlan{entries: entries, tab: tab, mode: mode}
	for _, e := range entries {
		n, err := link.ParseNode(e.Raw)
		if err != nil {
			if len(entries) > 1 {
				return nil, "chain: unparseable config in selection"
			}
			return nil, err.Error()
		}
		e.mu.Lock()
		e.Protocol = string(n.Kind)
		e.mu.Unlock()
		p.nodes = append(p.nodes, n)
	}
	if why := p.addExit(); why != "" {
		return nil, why
	}
	p.name = hopNames(p.nodes)
	nodes := p.nodes
	if p.exit != nil {
		nodes = p.road
	}
	if len(nodes) == 1 {
		if why := enginecfg.UnsupportedReason(nodes[0]); why != "" {
			return nil, why
		}
		p.engine = enginecfg.EngineForNode(nodes[0])
		return p, ""
	}

	// Two engines when the chain mixes hops only xray gets through (REALITY)
	// with hops only sing-box can dial at all (WireGuard, Hysteria2, TUIC).
	halves, why := enginecfg.SplitChain(nodes)
	if why != "" {
		return nil, why
	}
	if len(halves) == 2 {
		p.halves = halves
		return p, ""
	}
	p.engine = halves[0].Engine
	return p, ""
}

// configGone is the refusal of a row that left the tab before the click got here.
const configGone = "the configuration is no longer in the tab"

// refused is where the reason a configuration was not connected goes. With
// nothing up, that is the connection bar, and there is nothing to return. A
// connection that is up or coming up keeps the bar, and the reason is returned
// for the window to show.
func refused(e *ConfigEntry, tab, why string) string {
	if s := state.conn.snap().Status; s == ConnIdle || s == ConnError {
		setConnError(state.conn, e, tab, why)
		return ""
	}
	vlog("warning", "connect %s: %s — the current connection stays", autoLabel(e), why)
	return why
}

// connectByUser makes the connection the user has just asked for. The newest
// request is the one that counts: the attempt under way is given up for it, and
// one still waiting its turn is dropped when another follows.
func (p *connPlan) connectByUser() {
	gen := noteUserConnAction()
	// The user connected, so AUTO keeps the connection up from here on — but
	// does not move it to another server on its own account.
	autoWant.Store(true)
	autoLiveRtt.Store(0)
	ended := "reconnected by hand"
	if !p.again {
		ended = "switched by hand"
		p.byHand()
	}
	go func() {
		state.conn.actionMu.Lock()
		defer state.conn.actionMu.Unlock()
		if userConnGen.Load() == gen {
			noteSessionEndReason(ended) // the one that makes room for this
			up := p.connect(gen)
			if !up && p.unasked(state.conn.snap()) {
				p.kept, p.inPlace = nil, false
				up = p.connect(gen)
			}
			if up && p.forAuto {
				autoSession.Store(state.conn.snap().Session)
			}
			noteSessionEndReason("")
			if p.kept != nil {
				state.broadcast(SSEEvent{Type: "conn_kept", Payload: map[string]string{"name": p.name, "reason": p.kept.Error()}})
				notifyUnseen(notifyKept(p.name, errors.Is(p.kept, errNoAnswer)))
			} else if !up && userConnGen.Load() == gen && state.conn.snap().Status == ConnError {
				notifyUnseen(notifyNotConnected(p.name, trafficHeldNow()))
			}
		}
	}()
}

// byHand makes it a change to a server the user has picked: that one is gone to, and
// the one before is left at once, unless the open connections are to be kept.
func (p *connPlan) byHand() {
	p.inPlace, p.keepOpen = true, keepConnectionsOpen()
	p.stay = p.keepOpen
	p.ahead = !slices.ContainsFunc(p.entries, func(e *ConfigEntry) bool { return e.snap().PingStatus == StatusFailed })
}

// unasked reports whether cs has been kept only because the name of this server
// could not be looked up: the question went into the tunnel, and the server there
// is silent. Whether this one answers is not known then.
func (p *connPlan) unasked(cs ConnState) bool {
	return cs.Mode == ModeTUN && cs.NoAnswer && errors.Is(p.kept, errLookup) && !netprobe.NoSuchHost(p.kept)
}

// reread reads the servers anew. A lookup that has been given up may still write
// to the ones it was given (resolveServers).
func (p *connPlan) reread() {
	if q, why := planConnection(p.entries, p.tab, p.mode); why == "" {
		p.nodes, p.halves, p.road, p.exit = q.nodes, q.halves, q.road, q.exit
	}
}

// connect makes this connection, in the place of the one that is up, if any. It
// reports whether the connection is up with traffic going through it; when not,
// the reason is on the connection bar. gen is userConnGen as the caller knew
// it: a connect or disconnect by the user since then ends the attempt, and the
// state is left to that request. The caller holds actionMu.
func (p *connPlan) connect(gen int64) bool {
	cm := state.conn
	ctx, done := beginAttempt(gen)
	defer done()
	defer p.dropReady() // nothing, once it is in use
	if ctx.Err() != nil {
		return false
	}

	if p.inPlace {
		up := cm.snap()
		err := p.handOver(ctx, cm)
		switch {
		case err == nil:
			return true
		case errors.Is(err, errNewSession):
			if up.Status == ConnConnected {
				vlog("info", "connect %s: %v", p.name, err)
			}
		case up.Session != cm.snap().Session || ctx.Err() != nil:
			p.failed(ctx, cm, err)
			return false
		case p.stay:
			vlog("warning", "connect %s: %v — the current connection stays", p.name, err)
			p.kept = err
			return false
		default:
			// What is wrong with it is told of a connection of its own.
			vlog("info", "connect %s: beside the current connection: %v", p.name, err)
		}
		if p.ahead {
			p.ahead = false
			p.reread() // an address that was known from before (soonServerIP)
		}
		p.standby = false // the others will be gone
	}

	// Proxy after proxy leaves the system proxy set: nothing goes out directly
	// between the two.
	if p.mode == ModeTUN {
		tunnelFollows(cm)
	}
	stopConnectionLocked(cm, p.mode == ModeProxy, false)
	// After the teardown, and in both modes: a sweep an earlier disconnect left
	// running removes adapters and kills engines by path, the ones about to be
	// started included.
	awaitTUNReap()

	cm.mu.Lock()
	cm.state = p.state(ConnConnecting)
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})

	if err := p.start(ctx, cm); err != nil {
		p.failed(ctx, cm, err)
		return false
	}
	return true
}

// failed puts the reason on the connection bar, unless the attempt was given up
// for another request.
func (p *connPlan) failed(ctx context.Context, cm *connManager, err error) {
	if ctx.Err() != nil {
		vlog("info", "connect %s: given up, another request followed", p.name)
		return
	}
	if p.mode == ModeTUN {
		claimTUNIface("") // no such adapter, or one for the sweeps
	}
	// Set by the session before this one, and nothing listens there now. AUTO
	// keeps it until its last candidate has failed (autoSweepInFlight).
	if !autoSweepInFlight.Load() {
		dropSystemProxy()
	}
	setConnError(cm, p.entries[0], p.tab, err.Error())
}

// start brings the connection up. On an error nothing of it is left running.
func (p *connPlan) start(ctx context.Context, cm *connManager) error {
	if err := p.prepare(ctx); err != nil {
		return err
	}
	if p.mode == ModeTUN {
		return p.startTUN(ctx, cm)
	}
	return p.startProxy(ctx, cm)
}

// prepare is what comes before any engine.
func (p *connPlan) prepare(ctx context.Context) error {
	for _, n := range p.nodes {
		noteCertCheckOnXray(n)
	}
	if err := p.resolve(ctx); err != nil {
		return err
	}
	dpi.WaitStart(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if p.standby {
		dpi.EnsureServer(p.nodes[0]) // as for a test; the rest when it is moved to
		return ctx.Err()
	}
	p.tellBypass()
	return nil
}

func (p *connPlan) tellBypass() {
	// The addresses this machine dials, a chain's first hop: the VPN servers'
	// bypass acts on its handshake (dpi.EnsureConnServer), or the DPI bypass
	// keeps it out of its interception (dpi.NoteServers).
	dpi.EnsureConnServer(p.nodes[0])
	dpi.NoteServers(p.nodes[0].Dials()...)
}

// resolve looks the servers' names up, so that the engines get addresses: under
// the kill-switch and strict_route they could not ask for them themselves. The name
// of an exit that has an engine of its own is asked for over the others (nameExit).
func (p *connPlan) resolve(ctx context.Context) error {
	nodes := p.nodes
	if p.exit != nil {
		nodes = p.road
	}
	look := nameLookup(lookupServerIP)
	if p.ahead {
		look = soonServerIP
	}
	err := look.resolveAll(ctx, nodes...)
	if err != nil && !errors.Is(ctx.Err(), context.Canceled) { // the user's other request
		return fmt.Errorf("%w: %w", errLookup, err)
	}
	return err
}

// errLookup is a server whose name gave no address.
var errLookup = errors.New("resolve server")

// state is the connection as the window sees it.
func (p *connPlan) state(s ConnStatus) ConnState {
	e := p.entries[0]
	st := ConnState{
		Status: s, Mode: p.mode, ConnTab: p.tab, ConnRaw: e.Raw,
		EntryName: p.name,
	}
	if len(p.entries) > 1 {
		for i, e := range p.entries {
			st.Chain = append(st.Chain, p.nodes[i].Name)
			st.ChainRaws = append(st.ChainRaws, e.Raw)
		}
	}
	if p.fixed != "" {
		st.Exit, st.ExitRaw = p.exit.Name, p.fixed
	}
	return st
}

// goesUp makes st the session that is up, running on parts, and returns the
// number it is known by from here on. facts is what it was built with, taken
// before anything could change underneath it: the settings dialog only ever
// says what the next one will be.
func (cm *connManager) goesUp(st ConnState, parts sessionParts, facts *sessionFacts) (session uint64) {
	st.Status, st.Checking, st.StartedAt = ConnConnected, true, time.Now()
	st.Session = lastSession.Add(1)
	cm.mu.Lock()
	cm.sessionParts, cm.startedWith, cm.state = parts, facts, st
	cm.mu.Unlock()
	cm.compareSettings() // one may have been changed while the engines started
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	return st.Session
}

// holds is called once the check has passed: the connection is the one to
// restore, and it is watched from here on. iface is the tunnel's adapter.
func (p *connPlan) holds(cm *connManager, session uint64, parts sessionParts, iface string) {
	watchSession(cm, session, parts.engines(), iface)
	// After the check, so that a session that never carried anything is not the
	// one the next start brings back. For a chain, the "last" badge goes to the
	// exit — where the traffic comes out — and the restore gets every hop.
	var chain []string
	for _, e := range p.entries {
		chain = append(chain, e.Raw)
	}
	recordLastConnected(chain[len(chain)-1], chain, p.mode)
	cm.tellGaps()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	startUptimeTicker(cm, session)
	startStatsTicker(cm, session)
}

// ── the attempt under way ────────────────────────────────────────────────────

// connAttempt has the attempts under way: a connection being made, a search for
// another server beside the one in use.
var connAttempt struct {
	sync.Mutex
	last    int
	cancels map[int]context.CancelFunc
}

// beginAttempt gives an attempt the context its waits end with when the user
// connects or disconnects anything else. gen as for connect.
func beginAttempt(gen int64) (ctx context.Context, done func()) {
	ctx, cancel := context.WithCancel(context.Background())
	connAttempt.Lock()
	connAttempt.last++
	id := connAttempt.last
	if connAttempt.cancels == nil {
		connAttempt.cancels = map[int]context.CancelFunc{}
	}
	connAttempt.cancels[id] = cancel
	connAttempt.Unlock()
	if userConnGen.Load() != gen {
		cancel() // asked for before there was anything to cancel
	}
	return ctx, func() {
		connAttempt.Lock()
		delete(connAttempt.cancels, id)
		connAttempt.Unlock()
		cancel()
	}
}

// noteUserConnAction is called by every connect and disconnect the user asks
// for. It gives up the attempts under way and returns the new userConnGen.
func noteUserConnAction() int64 {
	gen := userConnGen.Add(1)
	autoForce.Store(false) // a "Switch now" not yet acted on is overtaken too
	connAttempt.Lock()
	defer connAttempt.Unlock()
	for _, cancel := range connAttempt.cancels {
		cancel()
	}
	return gen
}

// errOvertaken ends an attempt the user has replaced with another request.
var errOvertaken = errors.New("another request followed")

// pause waits for d, and reports false when ctx ended first.
func pause(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
