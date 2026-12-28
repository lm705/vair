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
	servers   []string // the addresses it dials
	// ask is the way to the server past the routing rules, for a question
	// whether it answers; nil without one.
	ask     func() *http.Transport
	counter *trafficCounter

	relays map[*relay]struct{} // guarded by legSwitch.mu
	done   chan struct{}       // closed when it is over
}

func newLeg(name string) *leg {
	return &leg{name: name, counter: &trafficCounter{}, relays: map[*relay]struct{}{}, done: make(chan struct{})}
}

// stop ends what it runs on.
func (l *leg) stop() {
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
	wg.Wait()
}

// answers asks the server for the check address.
func (l *leg) answers(ctx context.Context, address string) (ok bool, why string) {
	tr := l.ask()
	defer tr.CloseIdleConnections()
	ok, _, why = askThrough(ctx, tr, address, true)
	return ok, why
}

// relay is one connection on its way through a leg.
type relay struct {
	client net.Conn
	up     atomic.Int64
	down   atomic.Int64
	udp    atomic.Int64 // both ways, of a SOCKS association
	dest   atomic.Pointer[string]

	// legSwitch.look's own.
	moved  int64
	quiet  time.Time // nothing has moved since
	window int64     // moved when the present quarter of trickle began
}

func (r *relay) bytes() int64 { return r.up.Load() + r.down.Load() + r.udp.Load() }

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

	mu       sync.Mutex
	now      *leg
	old      []*leg   // the oldest first
	expected []string // the addresses of the server about to be tried
	looped   bool     // one of ours came back out of the tunnel (refuses)
	closed   bool
}

func newLegSwitch(l *leg) *legSwitch { return &legSwitch{now: l} }

// begin puts a new connection on the present server.
func (s *legSwitch) begin(client net.Conn) (*leg, *relay) {
	r := &relay{client: client, quiet: time.Now()}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now.relays[r] = struct{}{}
	return s.now, r
}

func (s *legSwitch) end(l *leg, r *relay) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(l.relays, r)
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
	if !slices.Contains(s.expected, host) && !slices.Contains(s.serversLocked(), host) {
		return false
	}
	s.looped = true
	return true
}

func (s *legSwitch) serversLocked() []string {
	out := slices.Clone(s.now.servers)
	for _, l := range s.old {
		out = append(out, l.servers...)
	}
	return out
}

// inUse are the addresses in use, the expected ones included, and the present
// server's nodes.
func (s *legSwitch) inUse() (servers []string, nodes []*link.Node) {
	s.mu.Lock()
	defer s.mu.Unlock()
	servers = append(s.serversLocked(), s.expected...)
	slices.Sort(servers)
	return slices.Compact(servers), s.now.nodes
}

// expect names the server about to be tried, none when it is over. It reports
// whether a connection of ours has come out of the tunnel since the last call.
func (s *legSwitch) expect(servers ...string) (looped bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	looped, s.looped, s.expected = s.looped, false, servers
	return looped
}

// maxOldLegs is how many earlier servers are kept for the connections on them.
const maxOldLegs = 2

// follow has every new connection go to next. The ones that are open stay where
// they are until they end (drain).
func (s *legSwitch) follow(next *leg) {
	s.mu.Lock()
	was := s.now
	s.now, s.expected = next, nil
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
}

// close ends all of it, with the session. The present server's last.
func (s *legSwitch) close() {
	s.mu.Lock()
	s.closed = true
	all := append(slices.Clone(s.old), s.now)
	s.old = nil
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
	open, closed := len(l.relays), s.closed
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

func (s *legSwitch) finish(l *leg) {
	l.stop()
	s.mu.Lock()
	select {
	case <-l.done:
		s.mu.Unlock()
		return
	default:
		close(l.done)
	}
	left := make([]*relay, 0, len(l.relays))
	for r := range l.relays {
		left = append(left, r)
	}
	s.mu.Unlock()
	for _, r := range left {
		r.client.Close()
	}
	keepCount(l.counter)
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
)

const trickleBytes = 64 << 10 // in relayQuiet

// drain looks after an earlier server until the last connection on it is over,
// or the server is.
func (s *legSwitch) drain(l *leg) {
	died := make(chan struct{}, len(l.engines))
	for _, e := range l.engines {
		go func() {
			<-e.gone
			died <- struct{}{}
		}()
	}
	t := time.NewTicker(legLook)
	defer t.Stop()
	began, asked, saved := time.Now(), time.Now(), time.Now()
	heard, silent := l.counter.ServerDown.Load(), 0
	for {
		select {
		case <-l.done:
			return
		case <-died:
			s.drop(l, "its engine stopped")
			return
		case <-t.C:
		}
		if s.look(l, time.Since(began) > relayTrickle) == 0 {
			s.drop(l, "the last connection on it is over")
			return
		}
		if time.Since(saved) > 30*time.Second {
			saved = time.Now()
			keepCount(l.counter)
		}
		if time.Since(asked) < legAsk || l.ask == nil {
			continue
		}
		asked = time.Now()
		if now := l.counter.ServerDown.Load(); now != heard {
			heard, silent = now, 0
			continue
		}
		if ok, _ := l.answers(context.Background(), liveCheckURL(state.conn)); ok {
			silent = 0
		} else if silent++; silent == 2 {
			// A program finds out at once, instead of waiting for an answer that
			// is not coming.
			s.drop(l, "it has stopped answering")
			return
		}
	}
}

// look closes the connections that have been left lying and returns how many
// there are.
func (s *legSwitch) look(l *leg, longAgo bool) (open int) {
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
		if now.Sub(r.quiet) >= relayQuiet || still && r.goesTo(dns) {
			r.client.Close()
		}
	}
	return len(l.relays)
}
