package core

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/directudp"
	"vair/internal/enginecfg"
	"vair/internal/link"
)

// The part of a connection that belongs to its server, and the switch between
// two of them.
//
// Programs connect to ports of Vair's own (the counting forwarders); the engine
// is behind them. A new server is a new engine, and with the ports in front of
// it left as they are the connections already open need not end: they go on over
// the engine they began with, and the new ones take the other. In TUN the same
// ports stand between the sing-box that has the adapter and the engine that has
// the server.

// leg is one server's part.
type leg struct {
	name      string
	engines   []*engineProc
	directUDP *directudp.Relay // a proxy session's; a tunnel has its own
	http      int              // the engine's ports
	socks     int
	nodes     []*link.Node
	servers   []string // the addresses it dials; road's, when it has one
	// road is what the engine reaches its server over, when that is the last of
	// several and the ones before it can change (road.go).
	road *road
	// ask is the way to the server past the routing rules, for a question
	// whether it answers; nil without one.
	ask     func() *http.Transport
	counter *trafficCounter

	relays map[*relay]struct{} // guarded by legSwitch.mu
	done   chan struct{}       // closed when it is over

	// The server has stopped answering (abandon): a connection stays on it only
	// for as long as something comes back over it. Guarded by legSwitch.mu.
	abandoned bool
	// It has been given new connections and has not answered anything yet (ahead).
	// Guarded by legSwitch.mu.
	unproven bool
	// Tunnels through it that wait for their programs (lay), and what its engine
	// makes of the first words of a connection.
	laid   laidTunnels
	sniffs sniffing
	// The listener they are laid through, when it is not the one for programs.
	laidPort  int
	laidLogin enginecfg.Login

	// When the server last sent anything (sinceStart), and since when it had been
	// doing so without a pause (flowPause).
	heard, flowing atomic.Int64
	// When a new connection last had its first answer, and how long that takes.
	// Guarded by legSwitch.mu.
	answered time.Time
	usual    time.Duration
}

func newLeg(name string) *leg {
	return &leg{name: name, counter: &trafficCounter{}, relays: map[*relay]struct{}{}, done: make(chan struct{})}
}

// stop ends what it runs on.
func (l *leg) stop() {
	l.laid.close()
	if l.directUDP != nil {
		l.directUDP.Close()
	}
	var wg sync.WaitGroup
	for _, e := range l.engines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.stop()
		}()
	}
	if l.road != nil {
		l.road.close()
	}
	wg.Wait()
}

// running are the engines it cannot do without.
func (l *leg) running() []*engineProc {
	if l.road == nil {
		return l.engines
	}
	return append(slices.Clone(l.engines), l.road.has().engines...)
}

func (l *leg) dials() []string {
	if l.road == nil {
		return l.servers
	}
	return l.road.servers()
}

// answers asks the server for the check address.
func (l *leg) answers(ctx context.Context, address string) (ok bool, why string) {
	if l.ask == nil {
		return false, "there was no free port to ask it by"
	}
	ok, _, why = askThrough(ctx, question{address: address, by: l.ask, viaProxy: true, once: true})
	return ok, why
}

// stopped reports whether an engine of it has ended by itself.
func (l *leg) stopped() bool {
	for _, e := range l.running() {
		select {
		case <-e.gone:
			return true
		default:
		}
	}
	return false
}

// relay is one connection on its way through a leg.
type relay struct {
	client net.Conn
	// on is the leg it is on, which is changed with legSwitch.mu held.
	on      atomic.Pointer[leg]
	opening atomic.Pointer[opening]
	up      atomic.Int64
	down    atomic.Int64
	udp     atomic.Int64 // both ways, of a SOCKS association
	back    atomic.Int64 // what its server has sent, as trafficCounter.ServerDown
	assoc   atomic.Pointer[udpAssoc]
	dest    atomic.Pointer[string]
	tls     atomic.Pointer[tunnelRequest] // of a TLS connection: how it was asked for
	last    atomic.Int64                  // when its server last sent anything (sinceStart)

	// What follows is guarded by legSwitch.mu. look's own:
	moved  int64
	quiet  time.Time // nothing has moved since
	window int64     // moved when the present quarter of trickle began

	// note's:
	sent, got int64
	asked     time.Time // it has waited for an answer since; zero: for none
	heard     time.Time // when something last came back
	excused   bool      // the server has answered us while it waited: it is the site
}

func (r *relay) bytes() int64 { return r.up.Load() + r.down.Load() + r.udp.Load() }

// came takes down n bytes from the server.
func (r *relay) came(n int64, on *trafficCounter) {
	on.ServerDown.Add(n)
	r.back.Add(n)
	at := int64(sinceStart())
	r.last.Store(at)
	l := r.on.Load()
	if at-l.heard.Swap(at) > int64(flowPause) {
		l.flowing.Store(at)
	}
}

// sinceStart is a time of day that fits an atomic and does not follow the clock
// when that is set.
func sinceStart() time.Duration { return time.Since(programStart) }

var programStart = time.Now()

// note takes down what has moved since the last call. since is when the server was
// last known to answer: what was asked before is not its silence.
func (r *relay) note(now, since time.Time) {
	sent, got := r.up.Load(), r.back.Load()
	switch {
	case got != r.got:
		r.asked, r.heard, r.excused = time.Time{}, now, false
		if at := r.last.Load(); at > 0 {
			r.heard = programStart.Add(time.Duration(at))
		}
	case sent != r.sent && !r.asked.After(since):
		r.asked = now
	}
	r.sent, r.got = sent, got
}

// waits is how long it has waited for an answer. Of a UDP association that
// cannot be told: many a datagram asks for nothing.
func (r *relay) waits(now, since time.Time) time.Duration {
	if !r.asked.After(since) || r.assoc.Load() != nil {
		return 0
	}
	return now.Sub(r.asked)
}

// leave takes it off its server, which is not the present one any more: that is
// next. One without an answer yet is asked there (opening.goOver), a UDP
// association goes over by itself (udpAssoc.follow), and a program whose connection
// is closed opens another. legSwitch.mu is held: once r has moved, its end is one on
// the present server.
func (r *relay) leave(next *leg) {
	if a := r.assoc.Load(); a != nil {
		a.back.Load().close()
	} else if o := r.opening.Load(); o == nil || !o.goOver(next) {
		r.client.Close()
	}
}

// ends reports whether leave would close it. legSwitch.mu is held.
func (r *relay) ends() bool {
	o := r.opening.Load()
	return r.assoc.Load() == nil && (o == nil || !o.canGoOver())
}

// goesTo reports whether it is for host.
func (r *relay) goesTo(host string) bool {
	d := r.dest.Load()
	if d == nil || host == "" {
		return false
	}
	h, _, err := net.SplitHostPort(*d)
	return err == nil && h == host
}

// legSwitch is where a session's forwarders lead: the present server for every
// new connection, and earlier ones for as long as connections are open on them.
type legSwitch struct {
	listeners string       // what the ports in front were asked to be (proxyListeners)
	tunnel    *tunnelShape // of a session in front of which a tunnel stands

	mu  sync.Mutex
	now *leg
	// before is the server in use while now is one that has not answered yet
	// (ahead), nil otherwise.
	before   *leg
	old      []*leg // the oldest first
	expected []*expectation
	closed   bool
	race     race
}

// expectation is a server being tried beside the present one: the addresses its
// engine dials, and whether one of those connections came back out of the tunnel
// (refuses).
type expectation struct {
	servers []string
	looped  bool
}

func newLegSwitch(l *leg) *legSwitch { return &legSwitch{now: l} }

// begin puts a new connection on the present server.
func (s *legSwitch) begin(client net.Conn) *relay {
	r := &relay{client: client, quiet: time.Now()}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.put(r, s.now)
	return r
}

// put has r be on l. mu is held.
func (s *legSwitch) put(r *relay, l *leg) {
	if was := r.on.Swap(l); was != nil {
		delete(was.relays, r)
	}
	l.relays[r] = struct{}{}
}

func (s *legSwitch) end(r *relay) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(r.on.Load().relays, r)
}

// move takes r over to the present server from one that is over. Nil when there is
// no other, or the session has ended.
func (s *legSwitch) move(r *relay) *leg {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.now == r.on.Load() {
		return nil
	}
	s.put(r, s.now)
	n := r.bytes()
	r.quiet, r.moved, r.window = time.Now(), n, n
	return s.now
}

// unanswered is how long a connection of the present server has waited for an
// answer, the one that has waited the longest. since is as in relay.note.
func (s *legSwitch) unanswered(now, since time.Time) (longest time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for r := range s.now.relays {
		r.note(now, since)
		longest = max(longest, r.waits(now, since))
	}
	return longest
}

// refuses reports whether a connection that came out of the tunnel must not go
// into it: it is an engine's own, to a server of ours. Around it would go for
// ever, from the engine to the tunnel and back.
func (s *legSwitch) refuses(dest string) bool {
	host, _, err := net.SplitHostPort(dest)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ours := slices.Contains(s.serversLocked(), host)
	for _, e := range s.expected {
		if slices.Contains(e.servers, host) {
			e.looped, ours = true, true
		}
	}
	return ours
}

func (s *legSwitch) serversLocked() []string {
	out := slices.Clone(s.now.dials())
	if s.before != nil {
		out = append(out, s.before.dials()...)
	}
	for _, l := range s.old {
		out = append(out, l.dials()...)
	}
	return out
}

// inUse are the addresses in use, the expected ones included, and the present
// server's nodes.
func (s *legSwitch) inUse() (servers []string, nodes []*link.Node) {
	s.mu.Lock()
	defer s.mu.Unlock()
	servers = s.serversLocked()
	for _, e := range s.expected {
		servers = append(servers, e.servers...)
	}
	slices.Sort(servers)
	return slices.Compact(servers), s.now.nodes
}

// expect names a server about to be tried, until forget.
func (s *legSwitch) expect(servers ...string) *expectation {
	e := &expectation{servers: servers}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expected = append(s.expected, e)
	return e
}

func (s *legSwitch) forget(e *expectation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expected = slices.DeleteFunc(s.expected, func(have *expectation) bool { return have == e })
}

// cameBack reports whether a connection to the server of e has come out of the
// tunnel since the last call.
func (s *legSwitch) cameBack(e *expectation) (looped bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	looped, e.looped = e.looped, false
	return looped
}

// maxOldLegs is how many earlier servers are kept for the connections on them.
const maxOldLegs = 2

// follow has every new connection go to next. The ones that are open stay where
// they are until they end (drain). was is the server they are on.
func (s *legSwitch) follow(next *leg) (was *leg) {
	s.mu.Lock()
	if s.before != nil && s.now == next {
		s.now = s.before // it was sent ahead
	}
	was, s.before = s.now, nil
	s.now, next.unproven = next, false
	s.race.begin()
	s.old = append(s.old, was)
	var tooMany []*leg
	if n := len(s.old) - maxOldLegs; n > 0 {
		tooMany = slices.Clone(s.old[:n])
	}
	s.mu.Unlock()
	for _, l := range tooMany {
		s.drop(l, "two later servers have connections open")
	}
	go s.drain(was)
	return was
}

// ahead has new connections go to next at once, a server picked by hand which has
// not answered yet: the check of it takes as long as a first answer from it does,
// so it is made beside them. Until follow or back the server in use keeps what it
// has and gets what cannot be asked twice, and one that next hangs up on is asked
// there.
func (s *legSwitch) ahead(next *leg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.before != nil {
		return
	}
	s.before, s.now, next.unproven = s.now, next, true
	s.race.begin()
}

// back undoes ahead: next has not answered in time. New connections go to the server
// in use again, and those that wait for next are asked there too; whoever answers
// first has them. After over next is not waited for any more.
func (s *legSwitch) back(next *leg, over bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.before != nil && s.now == next {
		s.now, s.before = s.before, nil
		s.race.begin()
	}
	if s.closed || s.now == next {
		return
	}
	for r := range next.relays {
		if a := r.assoc.Load(); a != nil {
			a.back.Load().close() // it goes over by itself (udpAssoc.follow)
		} else if o := r.opening.Load(); o != nil && (over || !o.askToo(s.now)) {
			o.goOver(s.now)
		}
	}
}

// close ends all of it, with the session. The present server's last.
func (s *legSwitch) close() {
	s.mu.Lock()
	s.closed = true
	all := append(slices.Clone(s.old), s.now)
	if s.before != nil {
		all = append(all, s.before)
	}
	s.old, s.before = nil, nil
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, l := range all {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.finish(l)
		}()
	}
	wg.Wait()
	if s.tunnel != nil {
		s.tunnel.dropFiles()
	}
}

// drop ends an earlier server's part and the connections that are left on it.
func (s *legSwitch) drop(l *leg, why string) {
	s.mu.Lock()
	i := slices.Index(s.old, l)
	if i >= 0 {
		s.old = slices.Delete(s.old, i, i+1)
	}
	open, closed := 0, s.closed
	for r := range l.relays {
		if r.ends() {
			open++
		}
	}
	s.mu.Unlock()
	if i < 0 || closed {
		return
	}
	if open > 0 {
		why += fmt.Sprintf(" — connections closed: %d", open)
	}
	vlog("info", "the server before, %s: %s", l.name, why)
	s.finish(l)
	if s.tunnel != nil {
		// Its address is no longer one of ours.
		if err := s.tunnel.lead(s); err != nil {
			vlog("warning", "tunnel: %v", err)
		}
	}
}

// abandon is for an earlier server that has stopped answering. Its connections
// are closed: a program finds out at once, instead of waiting for an answer that
// is not coming. Not the ones that go on: a server that takes no new connections
// can still serve the old ones, and in proxy mode a site that goes around the
// VPN passes the same engine. since is when it was asked what it has not answered.
func (s *legSwitch) abandon(l *leg, since time.Time) {
	const why = "it has stopped answering"
	now := time.Now()
	s.mu.Lock()
	l.abandoned = true
	closed, kept := 0, 0
	for r := range l.relays {
		r.note(now, now)
		switch {
		case r.heard.After(since):
			kept++
		case r.ends():
			closed++
		}
	}
	if kept == 0 || s.closed {
		s.mu.Unlock()
		s.drop(l, why)
		return
	}
	for r := range l.relays {
		if !r.heard.After(since) {
			r.leave(s.now)
		}
	}
	s.mu.Unlock()
	vlog("info", "the server before, %s: %s — connections closed: %d, still in use: %d", l.name, why, closed, kept)
}

// goesOn reports whether it is one an abandoned server still serves.
func (r *relay) goesOn(now time.Time) bool { return now.Sub(r.heard) < relayAbandoned }

// dropOld ends every earlier server's part.
func (s *legSwitch) dropOld(why string) {
	s.mu.Lock()
	old := slices.Clone(s.old)
	s.mu.Unlock()
	for _, l := range old {
		s.drop(l, why)
	}
}

func (s *legSwitch) finish(l *leg) {
	if s.empty(l) {
		defer keepCount(l.counter)
	}
	l.stop()
}

// empty takes the connections off a server that is over, while its engine still
// runs: one that has said nothing yet cannot tell the engine's end from its site's.
// first is false when that has been done already.
func (s *legSwitch) empty(l *leg) (first bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-l.done:
		return false
	default:
		close(l.done)
	}
	for r := range l.relays {
		if s.closed {
			r.client.Close()
		} else {
			r.leave(s.now)
		}
	}
	return true
}

// keepCount takes what a server's counter has gathered into the lifetime total,
// or leaves it out while statistics are off.
func keepCount(c *trafficCounter) {
	if statsEnabled() {
		persistCounterDelta(c)
	} else {
		skipUncounted(c)
	}
}

// ── the connections left behind ──────────────────────────────────────────────

// How long they may stay. A connection nothing passes through is one its
// program has forgotten, or keeps for later, and a new one costs it nothing;
// one that is in use may take as long as it needs — a broadcast is one
// connection for hours — but after an hour what hardly moves is not worth a
// server of its own.
var (
	legLook      = time.Second
	relayQuiet   = 5 * time.Minute
	relayTrickle = time.Hour
	legAsk       = 15 * time.Second
	// On a server that has stopped answering: longer than a check takes, for the
	// connections are not looked at meanwhile.
	relayAbandoned = checkWithin + 2*time.Second
)

const trickleBytes = 64 << 10 // in relayQuiet

// drain looks after an earlier server until the last connection on it is over,
// or the server is.
func (s *legSwitch) drain(l *leg) {
	engines := l.running()
	died := make(chan struct{}, len(engines))
	for _, e := range engines {
		go func() {
			<-e.gone
			died <- struct{}{}
		}()
	}
	t := time.NewTicker(legLook)
	defer t.Stop()
	began, asked, saved := time.Now(), time.Now(), time.Now()
	heard, silent := l.counter.ServerDown.Load(), 0
	var answered time.Time
	for {
		select {
		case <-l.done:
			return
		case <-died:
			s.drop(l, "its engine stopped")
			return
		case <-t.C:
		}
		open, waits := s.look(l, time.Since(began) > relayTrickle, answered)
		if open == 0 {
			s.drop(l, "the last connection on it is over")
			return
		}
		if time.Since(saved) > 30*time.Second {
			saved = time.Now()
			keepCount(l.counter)
		}
		if time.Since(asked) < legAsk || l.ask == nil || silent == 2 {
			continue
		}
		asked = time.Now()
		if now := l.counter.ServerDown.Load(); now != heard && waits < livenessSuspectAfter {
			heard, silent = now, 0
			continue
		}
		if ok, _ := l.answers(context.Background(), liveCheckURL(state.conn)); ok {
			silent, answered = 0, asked
		} else if silent++; silent == 2 {
			s.abandon(l, time.Now().Add(-relayAbandoned))
		}
	}
}

// look closes the connections that have been left lying. It returns how many
// there are, and for how long one has waited for an answer (unanswered).
func (s *legSwitch) look(l *leg, longAgo bool, since time.Time) (open int, waits time.Duration) {
	dns := ""
	if s.tunnel != nil {
		dns = s.tunnel.dns
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for r := range l.relays {
		n := r.bytes()
		still := n == r.moved
		if !still {
			r.moved = n
			if !longAgo || n-r.window > trickleBytes {
				r.quiet, r.window = now, n
			}
		}
		// The tunnel's own questions for names go on over one connection for as
		// long as somebody asks. Between two of them it can go: the next is
		// asked over the present server.
		r.note(now, since)
		waits = max(waits, r.waits(now, since))
		if now.Sub(r.quiet) >= relayQuiet || still && r.goesTo(dns) || l.abandoned && !r.goesOn(now) {
			r.leave(s.now)
		}
	}
	return len(l.relays), waits
}
