package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/osutil"
)

// ─────────────────────────── traffic counters ────────────────────
//
// We measure VPN traffic by inserting a tiny localhost TCP forwarder
// between the consumer (system proxy / the tunnel) and the engine that has
// the server. The forwarder passes bytes through unchanged, but tallies them
// per direction. The engine itself is unaware — we simply tell it to listen on an internal port
// and route the externally visible port through the counter.
//
// Why not xray's StatsService (gRPC)? It would buy nothing here and
// pull in the http2 package as a dependency. The forwarder is two dozen
// lines, has no external deps, and works identically for proxy mode and
// TUN mode, and for both engines.

// trafficCounter holds the byte counters for one VPN session. Up and
// Down are atomic so the reader/writer goroutines and the SSE
// broadcaster can touch them without locking.
//
// LastPersistedUp/Down record how many bytes from this session were
// already folded into the lifetime total on disk. The stats ticker
// periodically rolls (Up − LastPersistedUp) into the total and updates
// the marker; the final disconnect fold-in does the same for whatever
// is left. Apart from those markers we never decrement Up/Down — the
// session display in the UI must stay monotonically increasing for the
// whole session.
type trafficCounter struct {
	Up   atomic.Int64
	Down atomic.Int64

	// fold is held while bytes move from here into the lifetime total: the
	// ticker and a disconnect did it at the same moment, and the total got them
	// twice.
	fold              sync.Mutex
	LastPersistedUp   atomic.Int64
	LastPersistedDown atomic.Int64

	// SkippedUp/SkippedDown are the bytes that crossed while statistics were
	// switched off. Statistics leave them out of what they show and keep; Up
	// and Down stay whole, because the liveness checks read the raw traffic.
	SkippedUp   atomic.Int64
	SkippedDown atomic.Int64

	// What was counted before the present session, when that goes on with the same
	// exit (begin).
	beforeUp, beforeDown atomic.Int64

	// ServerDown is the part of Down that can only have come from the server:
	// a connection's bytes back count here once it has received more than
	// serverReplyMin. Below that it may be nothing but the engine's own reply
	// to the proxy handshake — "200 Connection established", a SOCKS reply —
	// which it sends whether or not the server is there, and which made a dead
	// server look alive to the liveness checks for as long as anything tried
	// to connect.
	ServerDown atomic.Int64
}

// serverReplyMin is more than any proxy handshake reply and less than what a
// server sends back on any real exchange (a TLS handshake alone carries a
// certificate).
const serverReplyMin = 512

// skipUncounted sets aside what crossed since the last fold-in without adding
// it to the lifetime total. Called every tick while statistics are off, so
// switching them back on does not bring the off period into the total.
func skipUncounted(c *trafficCounter) {
	c.fold.Lock()
	defer c.fold.Unlock()
	up, down := c.Up.Load(), c.Down.Load()
	c.SkippedUp.Add(up - c.LastPersistedUp.Load())
	c.SkippedDown.Add(down - c.LastPersistedDown.Load())
	c.LastPersistedUp.Store(up)
	c.LastPersistedDown.Store(down)
}

// counted is the session's traffic as statistics saw it: without what crossed
// while they were off.
func (c *trafficCounter) counted() (up, down int64) {
	return c.Up.Load() - c.SkippedUp.Load() - c.beforeUp.Load(), c.Down.Load() - c.SkippedDown.Load() - c.beforeDown.Load()
}

// begin has counted start from zero, for a session that goes on with the counter of
// the one before.
func (c *trafficCounter) begin() {
	up, down := c.counted()
	c.beforeUp.Add(up)
	c.beforeDown.Add(down)
}

// statsTick is one second of the stats ticker, apart from the broadcast: it
// reports whether statistics are counting now. wasOn and ticks are the
// ticker's own state.
func statsTick(c *trafficCounter, enabled bool, wasOn *bool, ticks *int) bool {
	if !enabled {
		// The part of the session seen while statistics were on is kept first
		// — up to 30 s of it may not have been folded in yet — and from then
		// on nothing is.
		if *wasOn {
			persistCounterDelta(c)
			*wasOn = false
		}
		skipUncounted(c)
		return false
	}
	*wasOn = true
	*ticks++
	if *ticks >= 30 {
		*ticks = 0
		persistCounterDelta(c)
	}
	return true
}

// countingReader wraps an io.Reader and tallies the bytes it produces
// into an atomic counter. Used by relayCountedConn for both directions.
type countingReader struct {
	r io.Reader
	// of is the connection: its own counters become its row's, and the server it is
	// on has the others. That can change on the way (opening).
	of *relay
	// back is the direction from the server. seen is what has come so far, to know
	// when it has passed serverReplyMin.
	back bool
	seen int64
	// spy, on the client's side, reads what the connection is for (relayspy.go).
	spy *destSpy
	// refused, set by spy, ends the connection before its request is passed on.
	refused *atomic.Bool
	// watch, on the client's side of a SOCKS port, reads the command of the
	// request (socksudp.go).
	watch *socksCmdWatch
}

var errRefused = errors.New("refused")

func (cr *countingReader) Read(p []byte) (int, error) {
	n, err := cr.r.Read(p)
	if n > 0 {
		counter := cr.of.on.Load().counter
		if cr.back {
			counter.Down.Add(int64(n))
			cr.of.down.Add(int64(n))
			if cr.seen += int64(n); cr.seen > serverReplyMin {
				cr.of.came(int64(n), counter)
			}
		} else {
			counter.Up.Add(int64(n))
			cr.of.up.Add(int64(n))
		}
		if cr.spy != nil {
			cr.spy.feed(p[:n])
			if cr.refused.Load() {
				return 0, errRefused
			}
		}
		if cr.watch != nil {
			cr.watch.feed(p[:n])
		}
	}
	return n, err
}

// relayLabelTUN marks the forwarder that sits between the two engines of a
// tunnel — one hands it the connection, the other dials it out. Its clients are
// Vair's own engine rather than the user's programs, which changes what a row
// from it can honestly say; see relayCountedConn.
const relayLabelTUN = "tun-socks"

// startCountingForwarder accepts connections on bindHost:listenPort and forwards
// them to the engine of the server that is the present one in to, counting bytes
// in both directions. listenPort==0 lets the OS pick a free port. bindHost is
// "127.0.0.1" for local-only listeners or "0.0.0.0" to expose on the LAN.
//
// Returns the actual listen port (useful when listenPort was 0) and an
// error. The returned cancel context, when cancelled, closes the listener
// and stops accepting new connections; existing relays drain naturally.
func startCountingForwarder(ctx context.Context, bindHost string, listenPort int, to *legSwitch, label string) (int, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", bindHost, listenPort))
	if err != nil {
		return 0, fmt.Errorf("listen on %s:%d: %w", bindHost, listenPort, err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	go serveCounted(ctx, ln, to, label)
	return port, nil
}

// serveCounted relays what ln accepts until ctx ends.
func serveCounted(ctx context.Context, ln net.Listener, to *legSwitch, label string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			// Only the listener's own end is one. A connection reset before
			// it was accepted, a moment without free descriptors: with the
			// loop ended by those, the port took connections nobody served.
			if errors.Is(err, net.ErrClosed) || !pause(ctx, 50*time.Millisecond) {
				return
			}
			continue
		}
		go relayCountedConn(conn, to, label)
	}
}

// relayCountedConn shuttles bytes between a client and the engine, counting
// uplink (client→engine) and downlink (engine→client) into the server's
// counter. Closes both connections when both directions have ended.
//
// Everything is forwarded from the first byte. Which connection it is — the
// row in the connections panel — is read off the client's bytes on the way
// through (relayspy.go) and opened the moment the request has been seen; the
// connection's own counters become the row's, so the bytes before that moment
// are on it too.
func relayCountedConn(client net.Conn, to *legSwitch, label string) {
	defer client.Close()
	r := to.begin(client)
	defer to.end(r)
	port := func(l *leg) int {
		if label == "proxy-http" {
			return l.http
		}
		return l.socks
	}
	engine, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port(r.on.Load())), 5*time.Second)
	if err != nil {
		return
	}
	target := newOpening(engine, to, r, port)
	defer target.Close()

	opened := time.Now()
	var row atomic.Pointer[connEntry]
	defer func() {
		if e := row.Load(); e != nil {
			connEnd(e)
		}
	}()
	var spy *destSpy
	var refused atomic.Bool
	watched := connectionsWatched()
	if watched || label == relayLabelTUN {
		var onName func(string)
		if watched {
			onName = func(name string) {
				if e := row.Load(); e != nil {
					nameRelayRow(e, name)
				}
			}
		}
		spy = newDestSpy(func(dest string) {
			if label == relayLabelTUN {
				r.dest.Store(&dest)
				if to.refuses(dest) {
					refused.Store(true)
					return
				}
			}
			if !watched {
				return
			}
			if e := openRelayRow(dest, client, opened, label, &r.up, &r.down); e != nil {
				row.Store(e)
			}
		}, onName)
	}

	// A SOCKS client asking for UDP — a device on the network, a program here,
	// sing-box in TUN mode — gets Vair's relay, which it can reach and which
	// counts (socksudp.go); everything else passes as it is.
	var watch *socksCmdWatch
	var fromEngine io.Reader = target
	udpOver := func() {}
	if label == "proxy-socks" || label == relayLabelTUN {
		w, wrap, cleanup := socksUDPRelay(client, target, r)
		defer cleanup()
		udpOver = cleanup
		if w != nil {
			watch, fromEngine = w, wrap(target)
		}
	}

	// Two goroutines, one per direction. Each finishes when its source
	// hits EOF or its destination closes. We wait for both with a
	// WaitGroup so we don't tear down the connections mid-flush.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(target, &countingReader{r: client, of: r, spy: spy, refused: &refused, watch: watch}) //nolint:errcheck
		if refused.Load() {
			client.Close()
		}
		// Signal write half-close so the engine sees the end of the upstream;
		// it can finish flushing its response before we tear everything
		// down. Errors here are benign.
		target.CloseWrite() //nolint:errcheck
		udpOver()
	}()
	go func() {
		defer wg.Done()
		io.Copy(client, &countingReader{r: fromEngine, of: r, back: true}) //nolint:errcheck
		if a := r.assoc.Load(); a != nil {
			a.follow(to)
		}
		if c, ok := client.(*net.TCPConn); ok {
			c.CloseWrite() //nolint:errcheck
		}
	}()
	wg.Wait()
}

// openRelayRow opens the row for a relayed connection whose destination has just
// been read, and points it at the relay's counters.
//
// Who asked for it — but only where the answer means anything. In proxy mode
// the client of this relay is the user's own program; in TUN it is sing-box,
// one step further along the same chain, and naming it would put "sing-box" in
// the program column of every row on the machine. Unknown is the truth there.
//
// The verdict is left empty in proxy mode: which way a connection goes is the
// engine's decision and it says so in its own log a moment later, so claiming
// "proxy" here would label a direct-routed connection as tunnelled. In TUN this
// relay only ever carries what the engine has already decided to tunnel.
func openRelayRow(dest string, client net.Conn, opened time.Time, label string, up, down *atomic.Int64) *connEntry {
	var live *connEntry
	process, via := "", ""
	if label == relayLabelTUN {
		// The engine is one step ahead of us on the same connection: take the
		// row it has already opened rather than list the connection twice.
		live = adoptEngineRow(dest)
		via = "proxy"
	} else {
		process = osutil.ProcessForLocalPort(client.RemoteAddr().String(), opened)
	}
	if live == nil {
		live = connBegin(dest, process, via, "", true)
	}
	if live == nil {
		return nil
	}
	conns.Lock()
	live.Up, live.Down = up, down
	conns.Unlock()
	return live
}

// nameRelayRow shows the name the client meant in place of a bare address.
func nameRelayRow(e *connEntry, name string) {
	conns.Lock()
	defer conns.Unlock()
	host, port, err := net.SplitHostPort(e.Dest)
	if err != nil || net.ParseIP(host) == nil {
		return
	}
	e.Dest = net.JoinHostPort(name, port)
}

// statsSnapshot returns a JSON-friendly view of current traffic
// counters. session_* fields are zero when the counter is nil (idle).
// total_* always reflects the value the lifetime total would take if
// we persisted right now — i.e. the value on disk plus whatever the
// live counter has accumulated since the last 30-second checkpoint.
// Without this fold-in, the displayed total would only tick once
// every 30 s (and on disconnect), confusing users who watch it.
func statsSnapshot(counter *trafficCounter) map[string]interface{} {
	if counter != nil {
		counter.fold.Lock()
		defer counter.fold.Unlock()
	}
	settingsMu.RLock()
	totalUp := appSettings.StatsTotalUp
	totalDown := appSettings.StatsTotalDown
	enabled := !appSettings.StatsDisabled
	settingsMu.RUnlock()
	var sessUp, sessDown int64
	if counter != nil {
		sessUp, sessDown = counter.counted()
		// Fold in the not-yet-persisted portion of this session so the
		// displayed total grows in lockstep with session bytes. The
		// next persist run will move these bytes into appSettings and
		// bump LastPersisted — at which point the same display value
		// comes from the disk side and the delta drops to zero, so the
		// total never jumps.
		totalUp += counter.Up.Load() - counter.LastPersistedUp.Load()
		totalDown += counter.Down.Load() - counter.LastPersistedDown.Load()
	}
	return map[string]interface{}{
		"session_up":   sessUp,
		"session_down": sessDown,
		"total_up":     totalUp,
		"total_down":   totalDown,
		"enabled":      enabled,
	}
}

// startStatsTicker broadcasts the current traffic counters once per
// second while the session is alive. It also folds session deltas into
// the lifetime total every 30 seconds so a crash never loses more than
// half a minute of data. Final fold-in happens in stopConnectionLocked.
func startStatsTicker(cm *connManager, session uint64) {
	go func() {
		t := time.NewTicker(1 * time.Second)
		defer t.Stop()
		var ticksSincePersist int
		wasOn := statsEnabled()
		for range t.C {
			cm.mu.Lock()
			ok := cm.state.Status == ConnConnected && cm.state.Session == session
			counter := cm.counter
			cm.mu.Unlock()
			if !ok || counter == nil {
				return
			}
			if !statsTick(counter, statsEnabled(), &wasOn, &ticksSincePersist) {
				continue
			}
			// Lossy — stats_update fires every second (or faster) and the
			// next pulse fully supersedes this one's byte tallies. Worst
			// case under buffer pressure the on-screen counter pauses for
			// one tick; never matters because the next tick replaces it.
			state.broadcast(SSEEvent{Type: "stats_update", Payload: statsSnapshot(counter), Lossy: true})
		}
	}()
}

// persistCounterDelta folds the unpersisted portion of the session
// counter into the lifetime total and updates the LastPersisted markers
// so the same bytes aren't counted again. Safe to call from anywhere;
// no-op when there's nothing new.
func persistCounterDelta(counter *trafficCounter) {
	counter.fold.Lock()
	up, down := counter.Up.Load(), counter.Down.Load()
	newUp, newDown := up-counter.LastPersistedUp.Load(), down-counter.LastPersistedDown.Load()
	if newUp > 0 || newDown > 0 {
		settingsMu.Lock()
		appSettings.StatsTotalUp += newUp
		appSettings.StatsTotalDown += newDown
		settingsMu.Unlock()
		counter.LastPersistedUp.Store(up)
		counter.LastPersistedDown.Store(down)
	}
	counter.fold.Unlock()
	if newUp > 0 || newDown > 0 {
		saveSettings()
	}
}

// statsEnabled reports whether traffic statistics collection is on.
// We store the negation (StatsDisabled) so the JSON zero-value/omitted
// case means "enabled", matching the default-on UI.
func statsEnabled() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return !appSettings.StatsDisabled
}
