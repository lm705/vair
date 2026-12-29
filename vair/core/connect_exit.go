package core

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"vair/internal/enginecfg"
	"vair/internal/link"
	"vair/internal/netprobe"
)

// A connection whose last server has an engine of its own (road.go), and the
// permanent exit: the last server of every connection, chosen in the settings.

// permanentExit is the link of that server, "" without one.
func permanentExit() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.PermanentExit
}

// ExitServer is the permanent exit as the window shows it: its row (Row.Key) and name,
// "" without one.
type ExitServer struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

func PermanentExit() ExitServer {
	raw := permanentExit()
	if raw == "" {
		return ExitServer{}
	}
	s := ExitServer{Key: nodeKey(raw), Name: "?"}
	if n, err := link.ParseNode(raw); err == nil {
		s.Name = n.Name
		if s.Name == "" {
			s.Name = n.Host
		}
	}
	return s
}

// SetPermanentExit makes a server the last one of every connection from the next one
// on; "" ends that. It returns why the server cannot be one.
func SetPermanentExit(raw string) string {
	if raw != "" {
		n, err := link.ParseNode(raw)
		if err != nil {
			return err.Error()
		}
		if why := cannotBeExit(n); why != "" {
			return why
		}
	}
	settingsMu.Lock()
	changed := appSettings.PermanentExit != raw
	appSettings.PermanentExit = raw
	now := appSettings
	settingsMu.Unlock()
	if changed {
		saveSettings()
		broadcastSettings(now)
		if state.conn.compareSettings() {
			state.broadcast(SSEEvent{Type: "conn_update", Payload: state.conn.snap()})
		}
		autoKick()
	}
	return ""
}

func cannotBeExit(n *link.Node) string {
	if !enginecfg.Roams(n) {
		return "only a WireGuard, Hysteria, Hysteria2 or TUIC server can be the permanent exit"
	}
	return enginecfg.UnsupportedReason(n)
}

// wayOver is the servers of a connection to raws with a permanent exit: that one
// last, unless it is what was asked for. added is whether it was not there already.
func wayOver(raws []string, exit string) (way []string, added bool, why string) {
	if exit == "" {
		return raws, false, ""
	}
	at := slices.IndexFunc(raws, func(raw string) bool { return link.NodeBody(raw) == link.NodeBody(exit) })
	switch {
	case at < 0:
		return append(slices.Clone(raws), exit), true, ""
	case at < len(raws)-1:
		return nil, false, "chain: the permanent exit can only be the last server"
	}
	return raws, false, ""
}

// addExit adds the permanent exit to the servers asked for, and sets the last one
// apart when it can have an engine of its own.
func (p *connPlan) addExit() (why string) {
	raw := permanentExit()
	_, added, why := wayOver(rawsOf(p.entries), raw)
	if why != "" {
		return why
	}
	if added {
		n, err := link.ParseNode(raw)
		if err != nil {
			why = err.Error()
		} else {
			why = cannotBeExit(n)
		}
		if why != "" {
			return "the permanent exit: " + why
		}
		p.nodes, p.fixed = append(p.nodes, n), raw
	}
	last := len(p.nodes) - 1
	if last == 0 || !enginecfg.Roams(p.nodes[last]) {
		return ""
	}
	p.road, p.exit = p.nodes[:last:last], p.nodes[last]
	if !enginecfg.CarriesUDP(p.road) {
		return "chain: a server before the last one does not carry UDP, and the last one is reached by it"
	}
	return enginecfg.UnsupportedReason(p.exit)
}

// leadsTo reports whether AUTO may pick a server when there is a permanent exit: one
// that carries UDP, and not the exit itself, which would be connected to straight.
func leadsTo(exit, raw string, n *link.Node) bool {
	return exit == "" || link.NodeBody(raw) != link.NodeBody(exit) && enginecfg.CarriesUDP([]*link.Node{n})
}

// isPermanentExit has a test of many servers leave it out: a test goes to a server
// straight, and this one is reached only through others. Its own buttons test it.
func isPermanentExit(raw string) bool {
	exit := permanentExit()
	return exit != "" && sameServer(raw, exit)
}

// ── its part of a connection ─────────────────────────────────────────────────

// roadLeg starts what has the servers before the exit. A question to the leg is put
// to them, and not to the exit.
func (p *connPlan) roadLeg(ctx context.Context, session *enginecfg.Session) (*leg, error) {
	start := p.startServer
	if len(p.halves) == 2 {
		start = p.startChainServer
	}
	l, err := p.legOfHop(ctx, session, start)
	if err == nil {
		l.name = hopNames(p.road)
	}
	return l, err
}

// nameExit looks up the exit's name over the servers before it. Asked for from here,
// it would tell the resolver, and with a resolver that is asked in plain DNS the
// provider too, which server is behind the one they see.
func (p *connPlan) nameExit(ctx context.Context, first *leg) error {
	err := nameLookup(func(ctx context.Context, host string) ([]net.IP, error) {
		if enginecfg.LocalName(host) {
			return lookupServerIP(ctx, host)
		}
		return lookupOnce(ctx, host, first.lookup)
	}).resolveAll(ctx, p.exit)
	if err != nil && ctx.Err() == nil {
		return fmt.Errorf("%w: %s: %w", errLookup, p.exit.Name, err)
	}
	return err
}

// lookup asks the bootstrap DNS for a name over the server: over HTTPS, and when it
// does not speak that, in plain DNS over TCP.
func (l *leg) lookup(ctx context.Context, host string) ([]net.IP, error) {
	server := bootstrapDNSIP()
	if ip := net.ParseIP(server); ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		server = defaultBootstrapDNS // the user's own is not there for the server
	}
	tr := l.ask()
	tr.ForceAttemptHTTP2 = true // as NewDoHClient
	defer tr.CloseIdleConnections()
	ips, err := netprobe.LookupDoH(ctx, &http.Client{Transport: tr, Timeout: askTimeout}, bootstrapDoHURL(server), host)
	if err == nil || errors.Is(err, netprobe.ErrNoSuchHost) || speaksDoH(server) {
		return ips, err
	}
	return netprobe.LookupIP(ctx, &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return l.dial(ctx, net.JoinHostPort(server, bootstrapDNSPort))
	}}, host)
}

// dial opens a connection to address over the server.
func (l *leg) dial(ctx context.Context, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(l.http)))
	if err != nil {
		return nil, err
	}
	if until, ok := ctx.Deadline(); ok {
		c.SetDeadline(until) //nolint:errcheck
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: address}, Host: address, Header: http.Header{}}
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(proxyAuthUser+":"+proxyAuthPass)))
	if err = req.Write(c); err == nil {
		var resp *http.Response
		if resp, err = http.ReadResponse(bufio.NewReader(c), req); err == nil && resp.StatusCode != http.StatusOK {
			err = errors.New(resp.Status)
		}
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func hopNames(nodes []*link.Node) string {
	names := make([]string, len(nodes))
	for i, n := range nodes {
		names[i] = n.Name
	}
	return strings.Join(names, " → ")
}

// startExit starts the engine of the exit for l, over a road of its own. build makes
// the configuration for the road's port.
func (p *connPlan) startExit(ctx context.Context, session *enginecfg.Session, l *leg, label string,
	start func(engine string, cfg map[string]interface{}, label string) (*engineProc, error),
	build func(road int) map[string]interface{}) error {
	first, err := p.roadLeg(ctx, session)
	if err != nil {
		return err
	}
	if err := p.nameExit(ctx, first); err != nil {
		first.stop()
		return err
	}
	if l.road, err = openRoad(first, p.exit.Dials()); err != nil {
		first.stop()
		return errors.New("no free port for the chain")
	}
	cfg := build(l.road.port())
	if cfg == nil {
		return errors.New("chain: this chain cannot be built")
	}
	l.sniffs = sniffingOf(cfg)
	noteEngineConfig(label, cfg)
	engine, err := start(enginecfg.EngineForNode(p.exit), cfg, label)
	if err != nil {
		return err
	}
	l.engines = []*engineProc{engine}
	if err := engine.listening(ctx, singboxConnTimeout, l.http, l.socks); err != nil {
		return err
	}
	vlog("info", "chain: %s has the exit, and reaches it over %s", engine.name, first.name)
	return nil
}

func (p *connPlan) startExitServer(ctx context.Context, session *enginecfg.Session, l *leg, _ int) error {
	err := p.startExit(ctx, session, l, "exit-server", startServerEngine, func(road int) map[string]interface{} {
		return session.ExitBehindTUN(p.exit, l.http, l.socks, road)
	})
	if err == nil {
		l.road.key = exitKey(session, p.mode, p.exit)
	}
	return err
}

func (p *connPlan) startExitProxy(ctx context.Context, l *leg, ports *proxyPorts) (*sessionFacts, error) {
	engine := enginecfg.EngineForNode(p.exit)
	session := proxySession(engine)
	facts := p.exitFacts(session)
	var err error
	if l.directUDP, err = openDirectUDP(session); err != nil {
		return nil, err
	}
	err = p.startExit(ctx, session, l, "exit-proxy", startEngine, func(road int) map[string]interface{} {
		cfg := session.ExitProxy(p.exit, l.http, l.socks, road)
		if cfg != nil {
			ports.addSourceFetch(engine, cfg, p.exit)
		}
		return cfg
	})
	if err != nil {
		return nil, err
	}
	l.road.key = exitKey(session, p.mode, p.exit) // with the address its name has
	return facts, nil
}

func (p *connPlan) exitFacts(session *enginecfg.Session) *sessionFacts {
	facts := captureSessionFacts(p.engineNames(false))
	facts.SiteNames, facts.recipe = siteNames(p.exit), p.recipe(session)
	return facts
}

// exitKey is the same for two engines of n that do the same.
func exitKey(session *enginecfg.Session, mode ConnMode, n *link.Node) string {
	s := *session
	s.DirectUDP = nil // ports of its own
	if mode == ModeTUN {
		return tunnelKey(s.ExitBehindTUN(n, 2, 3, 4))
	}
	return tunnelKey(s.ExitProxy(n, 2, 3, 4))
}

// engineNames is what the session panel calls the engines of a connection.
func (p *connPlan) engineNames(tunnel bool) string {
	used := []string{p.engine}
	for _, half := range p.halves {
		used = append(used, half.Engine)
	}
	if p.exit != nil {
		used = append(used, enginecfg.EngineForNode(p.exit))
	}
	xray, singbox := slices.Contains(used, "xray"), tunnel || slices.Contains(used, "singbox")
	switch {
	case xray && singbox:
		return "xray + sing-box"
	case xray:
		return "xray"
	}
	return "sing-box"
}

// ── another road ─────────────────────────────────────────────────────────────

const (
	// How long the exit has to answer over another road. One that is in use answers
	// in a fraction of it, and while the present road works nothing goes over that
	// one meanwhile.
	trialWithin = 3 * time.Second
	// What the exit has sent over the road before is waited for so long.
	roadOverlap = time.Second
)

// errExitSilent is a server that answers, while the exit does not answer over it.
var errExitSilent = errors.New("the server answers, but the exit does not answer over it")

// exitStays has the exits that did not go on with a client whose packets came from
// another address. With such a one a change takes a new engine.
var exitStays sync.Map // link.NodeBody

// sameExit is the road in use, when this connection has the same exit as the one that
// is up; nil when not. The exit is the present one's then, whose name has been looked
// up.
func (p *connPlan) sameExit(legs *legSwitch) *road {
	if p.exit == nil || legs == nil {
		return nil
	}
	now := legs.present()
	if now.road == nil {
		return nil
	}
	exit := now.nodes[len(now.nodes)-1]
	server := link.NodeBody(p.exit.Raw)
	if _, stays := exitStays.Load(server); stays || link.NodeBody(exit.Raw) != server {
		return nil
	}
	p.exit = exit
	p.nodes = append(p.road, exit)
	return now.road
}

// tryRoad starts the servers before the exit and has the exit answer over them, once
// taken allows them to be dialled. The leg it returns is still being tried: it is to
// take the road, or to be withdrawn.
func (p *connPlan) tryRoad(ctx context.Context, session *enginecfg.Session, legs *legSwitch, r *road, address string, taken func() error) (*leg, error) {
	var l *leg
	var err error
	if s := p.takeSpare(ctx, session, true); s != nil {
		l = s.leg
	} else if l, err = p.roadLeg(ctx, session); err != nil {
		return nil, err
	}
	if err = taken(); err != nil {
		l.stop()
		return nil, err
	}
	// While the present servers work, nothing is taken from them for one that is not
	// there: it is asked itself first. When they do not, both are asked at once.
	proven := make(chan error, 1)
	if p.standby {
		go func() { proven <- p.proves(ctx, l, address, nil) }()
	} else if err = p.proves(ctx, l, address, nil); err != nil {
		l.stop()
		return nil, err
	} else {
		proven <- nil
	}

	t := r.try(l, !p.standby)
	within, done := context.WithTimeout(ctx, trialWithin)
	defer done()
	go func() { // for something to answer
		now := legs.present()
		for within.Err() == nil {
			if ok, _ := now.answers(within, address); !ok {
				pause(within, 200*time.Millisecond)
				continue
			}
			return
		}
	}()
	select {
	case <-t.heard:
		return l, nil
	case <-within.Done():
	}
	r.withdraw(l)
	err = ctx.Err()
	if err == nil {
		err = <-proven
	}
	if err == nil {
		err = errExitSilent
	}
	l.stop()
	return nil, err
}

// startBesideRoad is startBeside where the exit stays: p.ready is the road over the
// new servers.
func (p *connPlan) startBesideRoad(ctx context.Context, was ConnState, legs *legSwitch, r *road) error {
	b := &besideLeg{session: was.Session, legs: legs, road: r}
	var session *enginecfg.Session
	taken := func() error { return nil }
	if p.mode == ModeTUN {
		var err error
		if session, taken, err = p.letOut(ctx, legs, b); err != nil {
			return err
		}
		b.facts = p.tunFacts(session)
	} else {
		session = proxySession(enginecfg.EngineForNode(p.exit))
		b.facts = p.exitFacts(session)
		b.ports = proxyPorts{http: was.HTTPPort, socks: was.SOCKSPort, srcFetch: was.SrcFetchPort, login: was.SrcFetchLogin}
	}
	defer func() {
		if p.ready == nil {
			b.release()
		}
	}()
	if exitKey(session, p.mode, p.exit) != r.key {
		return errOtherSettings
	}
	l, err := p.tryRoad(ctx, session, legs, r, b.facts.CheckURL, taken)
	if err != nil && b.expected != nil && legs.cameBack(b.expected) && pause(ctx, time.Second) {
		// It went into the tunnel: the engine has not read the file yet.
		l, err = p.tryRoad(ctx, session, legs, r, b.facts.CheckURL, taken)
	}
	if err != nil {
		return err
	}
	b.leg = l
	p.ready = b
	return nil
}

// errOtherSettings is an exit whose engine would be another one by now.
var errOtherSettings = errors.New("the settings have changed since the exit was connected")

// takeRoad has the exit reached over b from here on. What comes over the servers
// before is taken for a moment more.
func (b *besideLeg) takeRoad(nodes []*link.Node) (leave func()) {
	was := b.road.take(b.leg)
	b.legs.newRoad(nodes)
	return func() {
		time.Sleep(roadOverlap)
		b.road.leave(was)
		if b.legs.tunnel != nil { // its address is no longer one of ours
			if err := b.legs.tunnel.lead(b.legs); err != nil {
				vlog("warning", "tunnel: %v", err)
			}
		}
	}
}

// newRoad is a change of the servers before the exit of the present leg: it has just
// answered.
func (s *legSwitch) newRoad(nodes []*link.Node) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now.nodes = nodes
	s.race.begin()
}

func (s *legSwitch) present() *leg {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

// roadNow is the road of the present leg, nil without one.
func (s *legSwitch) roadNow() *road {
	if s == nil {
		return nil
	}
	return s.present().road
}

// serverRTT is the round trip of the server alone, where rtt was measured through a
// connection with a permanent exit: it is the servers before the exit that are
// compared and replaced. 0 when that is not known.
func (cm *connManager) serverRTT(ctx context.Context, cs ConnState, rtt time.Duration) time.Duration {
	if cs.Exit == "" {
		return rtt
	}
	r := cm.legsNow().roadNow()
	if r == nil {
		return 0
	}
	ask := r.has().ask
	ok, own, _ := askThrough(ctx, question{address: liveCheckURL(cm), by: func() *http.Transport { return ask() }, viaProxy: true})
	if !ok {
		return 0
	}
	return own
}
