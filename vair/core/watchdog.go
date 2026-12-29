package core

import (
	"context"
	"time"
	"vair/internal/osutil"
)

// The health of the connection that is up: what may be concluded without asking
// the network, when to ask, and when to stop trusting what was measured
// earlier.
//
// Whether a check is needed at all is the first question. Every fifteen seconds
// one sends a request through the tunnel to find out whether it still
// carries anything — while the user's own traffic is going through it and
// answering that question far better than any probe could. Vair copies every
// byte of that traffic through its own relay in both modes, so the counters are
// already in hand: bytes coming back are a sign of life, a connection that waits
// for its answer is the first sign of the failure the probe exists to catch, and
// neither costs a packet to observe.
//
// Whether its answer means anything is the second. A laptop that is shut and
// opened an hour later comes back to timers that all fired at once and a
// measurement an hour old, and one that has left its Wi-Fi has no server that
// answers — which used to read as a dead tunnel and cost the user their
// connection for no reason.

// livenessHint is what the byte counters say about a connection nobody has
// probed yet.
type livenessHint int

const (
	// livenessUnknown: nothing moved, or nothing here counts bytes (a tunnel
	// carried by the engine alone has no relay in the middle). Ask the network.
	livenessUnknown livenessHint = iota
	// livenessAlive: bytes came back through the tunnel since the last look.
	livenessAlive
	// livenessSuspect: bytes went out and none came back, for long enough that
	// an ordinary pause in a conversation no longer explains it.
	livenessSuspect
)

const (
	// How long traffic may leave with nothing returning before the tunnel is
	// worth asking about. Long enough to cover a slow request; a question asked
	// for nothing costs one request.
	livenessSuspectAfter = 3 * time.Second
	// A connection that is visibly carrying traffic is still probed, just
	// rarely: the panel shows a live round-trip time and the "too slow" check
	// reads it, so it must not go stale for the whole session.
	livenessQuietProbe = 2 * time.Minute
	// The least time between two probes asked for by suspicion alone. A
	// client that keeps opening short connections whose answers are too small
	// to count (serverReplyMin) looks suspect again seconds after every probe
	// that clears it.
	livenessSuspectRecheck = 10 * time.Second
)

// livenessWatch remembers the counters between ticks. Zero value is ready.
type livenessWatch struct {
	up, down int64
	seen     bool
	sentAt   time.Time // when bytes first went out with nothing coming back
	heardAt  time.Time // when the last came back
}

// look reports what the counters of a session have to say. A reconnect, whose
// counters start again at zero, takes a new watch (linkHealth): it is not
// traffic that stopped.
func (w *livenessWatch) look(up, down int64, now time.Time) livenessHint {
	if !w.seen {
		*w = livenessWatch{up: up, down: down, seen: true}
		return livenessUnknown
	}
	prevUp, prevDown := w.up, w.down
	w.up, w.down = up, down
	switch {
	case down > prevDown:
		w.sentAt, w.heardAt = time.Time{}, now
		return livenessAlive
	case up > prevUp:
		if w.sentAt.IsZero() {
			w.sentAt = now
		}
		if now.Sub(w.sentAt) >= livenessSuspectAfter {
			return livenessSuspect
		}
		return livenessUnknown
	default:
		// Nothing moved. An idle connection has not failed to answer — unless
		// what it sent last is still unanswered: a request does not stop
		// waiting for its reply because the client paused. Clearing it here
		// meant a client sending every few seconds, with quiet ticks between,
		// never had its silence add up, and a dead server was never suspected.
		if !w.sentAt.IsZero() && now.Sub(w.sentAt) >= livenessSuspectAfter {
			return livenessSuspect
		}
		return livenessUnknown
	}
}

// answered forgets the unanswered bytes: a probe has just come back, which
// answers the question they raised.
func (w *livenessWatch) answered() { w.sentAt = time.Time{} }

// linkHealth is what has been seen of one session. The next one starts with
// none of it.
type linkHealth struct {
	session uint64
	fails   int       // failed checks in a row
	asked   time.Time // the last check; zero before the first
	told    time.Time // and when it was over
	bytes   livenessWatch
	cleared time.Time // when it was last asked and answered
	doubted bool      // the next check is on suspicion (legSwitch.suspect)
	silent  time.Time // it was asked then, and has said nothing for a whole check and since

	alarms int       // searches for another server that were not needed after all
	calm   time.Time // and none is begun early before this
}

// checkWithin is how long a server has to answer a check, both of its requests
// included (question). One that is in use answers in a fraction of it.
const checkWithin = 4 * time.Second

// How soon after a failed check the next one goes out, from start to start.
//
// A server that has died usually keeps accepting connections — the socket opens,
// the handshake completes, and nothing comes back. Only a real request notices,
// and only failures in a row are trusted enough to act on. At a 30-second
// interval that is a minute and a half of a tunnel that swallows everything
// while the app says "connected".
const (
	// With another server to go to: at once, when the check took its whole time.
	checkAgain = checkWithin
	// And when that server has already answered: a check that failed at once, by a
	// refusal, is not waited after.
	checkAgainReady = time.Second
	// With none the connection ends, so a network that is gone for ten seconds
	// has to be told from a server that is gone.
	checkAgainIdle = 10 * time.Second
)

func (h *linkHealth) follow(cs ConnState) {
	if h.session != cs.Session {
		*h = linkHealth{session: cs.Session}
	}
}

// hint is what the traffic of the session says. Bytes that come back are not the
// last word: a server can go on serving the connections it has and take no new
// ones, and in proxy mode a site that goes around the VPN passes the same
// counters. One connection that waits for its answer in vain is enough to ask.
func (h *linkHealth) hint(cm *connManager) livenessHint {
	now := time.Now()
	up, down := cm.bytes()
	hint := h.bytes.look(up, down, now)
	if hint == livenessUnknown && now.Sub(h.bytes.heardAt) < autoRound {
		hint = livenessAlive // the counters are looked at several times in a round
	}
	legs := cm.legsNow()
	if legs != nil && legs.unanswered(now, h.cleared) >= livenessSuspectAfter {
		hint = livenessSuspect
	}
	h.doubted = legs != nil && legs.suspect(now)
	return hint
}

// due reports whether it is time to ask the tunnel. Bytes coming back are proof
// already, and bytes leaving into silence are the failure itself, caught sooner
// than the interval would have caught it. again is the time after a failed check.
func (h *linkHealth) due(cs ConnState, cm *connManager, again time.Duration) bool {
	h.follow(cs)
	if cs.Checking {
		return false // that check is the first
	}
	hint := h.hint(cm)
	wait := autoHealthInterval()
	switch {
	case h.fails > 0:
		// Whatever the counters say. A failed check is not a silent one: it opens
		// a connection, and a server that accepts and then answers nothing useful
		// still sends bytes back through the counting relay. They were read as
		// "traffic is flowing", the failures never added up, and a dead server
		// was never left.
		wait = min(wait, again)
	case h.doubted:
		wait = calmLeast
	case hint == livenessSuspect, hint == livenessAlive && cs.NoAnswer:
		wait = livenessSuspectRecheck
	case hint == livenessAlive:
		wait = livenessQuietProbe
	}
	last := h.asked
	if last.IsZero() {
		last = cs.StartedAt // it was checked when it came up
	}
	return time.Since(last) >= wait
}

// linkVerdict is what a check of the tunnel says about its server.
type linkVerdict int

const (
	// linkUnknown: nothing. The session has been replaced since, or the machine
	// slept through the question, or it has no network to ask over.
	linkUnknown linkVerdict = iota
	linkAlive
	linkDead
)

// check asks the tunnel whether it still carries traffic: how fast, or why not.
// It does not count the failure; the caller knows what else is one. slow, when
// there is one, is called when the answer does not come at once. A check that ctx
// ends says nothing.
func (h *linkHealth) check(ctx context.Context, cs ConnState, cm *connManager, within time.Duration, slow func()) (linkVerdict, time.Duration, string) {
	h.asked = time.Now()
	from := osutil.SinceBoot()
	hurry := time.Duration(0)
	if h.doubted {
		// A new connection takes a few round trips to its first answer.
		hurry = min(max(5*time.Duration(autoLiveRtt.Load())*time.Millisecond, patienceLeast), askAgainAfter)
	}
	road := cm.legsNow().roadNow()
	tried := road != nil && road.tried()
	alive, rtt, why := askLive(ctx, cm, question{within: within, hurry: hurry, slow: slow})
	if ctx.Err() != nil {
		return linkUnknown, 0, ""
	}
	h.told = time.Now()
	if alive && road != nil {
		if (tried || road.tried()) && !road.heardSince(h.asked) {
			alive, why = false, "the answer came over the server that is being tried"
		} else {
			rtt = cm.serverRTT(ctx, cs, rtt)
		}
	}
	if _, away := sleptThrough(from, 20*time.Second); away {
		h.fails, h.silent = 0, time.Time{}
		return linkUnknown, 0, ""
	}
	if !sessionStillOurs(cm, cs.Session) {
		return linkUnknown, 0, ""
	}
	if alive {
		h.bytes.answered()
		h.cleared, h.silent = h.asked, time.Time{}
		if legs := cm.legsNow(); legs != nil {
			legs.cleared(h.asked, h.doubted)
		}
		markNoAnswer(cm, cs.Session, false)
		noteLiveRTT(cs, rtt)
		return linkAlive, rtt, ""
	}
	if !networkLooksUp() {
		h.silent = time.Time{}
		return linkUnknown, 0, ""
	}
	switch took := h.told.Sub(h.asked); {
	case took < within-100*time.Millisecond: // it has failed at once
		h.silent = time.Time{}
	case h.silent.IsZero() && within >= checkWithin:
		h.silent = h.asked
	}
	autoLiveRtt.Store(0)
	if why == "" {
		why = "no answer"
	}
	return linkDead, 0, why
}

// markNoAnswer sets the NoAnswer of a session, while that is the one that is
// up, and reports whether it changed.
func markNoAnswer(cm *connManager, session uint64, on bool) bool {
	cm.mu.Lock()
	if cm.state.Status != ConnConnected || cm.state.Session != session || cm.state.NoAnswer == on {
		cm.mu.Unlock()
		return false
	}
	cm.state.NoAnswer = on
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	return true
}

// sleptThrough reports whether this program was stopped since from (as
// osutil.SinceBoot counts), in the middle of something that takes at most
// limit, and how long ago from is: the computer slept, or the process stood
// still — a paused virtual machine, a disk that swaps. What was measured before
// is no evidence about now.
//
// Not by the clock: a clock that is being corrected runs faster than time, and
// a check of a dead server took longer by it than any check can, so the failed
// checks were never counted.
func sleptThrough(from, limit time.Duration) (time.Duration, bool) {
	gap := osutil.SinceBoot() - from
	return gap, gap > limit+4*time.Second
}
