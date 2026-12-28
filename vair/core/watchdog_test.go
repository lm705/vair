package core

import (
	"testing"
	"time"
	"vair/internal/osutil"
)

// The counters answer the question the probe was being spent on, so what they
// are read to mean has to be exact: traffic that came back is proof, traffic
// that only went out is the failure being caught early, and an idle connection
// is neither.
func TestWhatTheByteCountersSayAboutALiveTunnel(t *testing.T) {
	var w livenessWatch
	t0 := time.Now()

	// The first look has nothing to compare against.
	if got := w.look(100, 100, t0); got != livenessUnknown {
		t.Errorf("first look = %v, want unknown", got)
	}
	// Bytes came back.
	if got := w.look(120, 400, t0.Add(2*time.Second)); got != livenessAlive {
		t.Errorf("with traffic returning = %v, want alive", got)
	}
	// Nothing moved at all: an idle connection has not failed to answer,
	// because nothing asked it anything.
	if got := w.look(120, 400, t0.Add(4*time.Second)); got != livenessUnknown {
		t.Errorf("idle = %v, want unknown", got)
	}
	// Bytes start leaving with nothing coming back. Not yet a verdict.
	if got := w.look(500, 400, t0.Add(6*time.Second)); got != livenessUnknown {
		t.Errorf("first unanswered send = %v, want unknown until it has lasted", got)
	}
	if got := w.look(900, 400, t0.Add(8*time.Second)); got != livenessUnknown {
		t.Errorf("two seconds of it = %v, want unknown", got)
	}
	// Long enough now that an ordinary pause does not explain it.
	if got := w.look(1400, 400, t0.Add(12*time.Second)); got != livenessSuspect {
		t.Errorf("%s of sending into silence = %v, want suspect", livenessSuspectAfter, got)
	}
	// One byte back clears it.
	if got := w.look(1400, 401, t0.Add(13*time.Second)); got != livenessAlive {
		t.Errorf("after an answer = %v, want alive", got)
	}

	// A client that sends now and then, with quiet ticks between: the request
	// is still unanswered in the pauses, and its silence adds up.
	if got := w.look(1500, 401, t0.Add(14*time.Second)); got != livenessUnknown {
		t.Errorf("a new unanswered send = %v, want unknown", got)
	}
	if got := w.look(1500, 401, t0.Add(16*time.Second)); got != livenessUnknown {
		t.Errorf("a pause after it = %v, want unknown so far", got)
	}
	if got := w.look(1500, 401, t0.Add(20*time.Second)); got != livenessSuspect {
		t.Errorf("a request still unanswered after a pause = %v, want suspect", got)
	}
	// A probe that came back answers it.
	w.answered()
	if got := w.look(1500, 401, t0.Add(22*time.Second)); got != livenessUnknown {
		t.Errorf("after a probe answered = %v, want unknown", got)
	}

	// A reconnect starts its counters at zero. Read against the old session's
	// totals that looks like traffic that stopped; it is a different session, and
	// it has a watch of its own (linkHealth.follow).
	h := linkHealth{session: 1, fails: 2, bytes: w}
	h.follow(ConnState{Session: 2})
	if h.fails != 0 {
		t.Error("a new session starts with the last one's failures")
	}
	w = h.bytes
	if got := w.look(0, 0, t0.Add(25*time.Second)); got != livenessUnknown {
		t.Errorf("first look at a new session = %v, want unknown", got)
	}
	// And the new session's own silence is timed from when it started, not
	// carried over from the old one.
	if got := w.look(10, 0, t0.Add(30*time.Second)); got != livenessUnknown {
		t.Errorf("the new session's first unanswered send = %v, want unknown", got)
	}
	if got := w.look(20, 0, t0.Add(40*time.Second)); got != livenessSuspect {
		t.Errorf("the new session sending into silence = %v, want suspect", got)
	}
}

// Looked at four times a round, a connection that is in use is still one that
// is in use between two answers.
func TestWhenTheConnectionIsAskedAbout(t *testing.T) {
	cm := &connManager{sessionParts: sessionParts{counter: &trafficCounter{}}}
	cs := ConnState{Status: ConnConnected, Session: 1, StartedAt: time.Now().Add(-time.Hour)}
	h := &linkHealth{}
	h.follow(cs)
	due := func(ago time.Duration, heard time.Duration, fails int) bool {
		now := time.Now()
		h.asked, h.fails, h.bytes = now.Add(-ago), fails, livenessWatch{seen: true, heardAt: now.Add(-heard)}
		return h.due(cs, cm, checkAgain)
	}
	for _, c := range []struct {
		name       string
		ago, heard time.Duration
		fails      int
		want       bool
	}{
		{"idle for less than the interval", 10 * time.Second, time.Hour, 0, false},
		{"idle for longer", 16 * time.Second, time.Hour, 0, true},
		{"heard a second ago", 16 * time.Second, time.Second, 0, false},
		{"in use, and not asked for long", 3 * time.Minute, time.Second, 0, true},
		{"failed just now", 3 * time.Second, time.Second, 1, false},
		{"failed, and it took its time", 4100 * time.Millisecond, time.Second, 1, true},
	} {
		if got := due(c.ago, c.heard, c.fails); got != c.want {
			t.Errorf("%s: due %v", c.name, got)
		}
	}

	// In use, and one connection waits for its answer in vain.
	l := newLeg("server")
	cm.legs = newLegSwitch(l)
	_, r := cm.legs.begin(nopConn{})
	r.asked = time.Now().Add(-livenessSuspectAfter)
	if !due(livenessSuspectRecheck, 0, 0) || due(livenessSuspectRecheck-time.Second, 0, 0) {
		t.Error("a connection that waits is not asked about, or too often")
	}
	h.cleared = time.Now() // a check was answered since
	if due(time.Minute, 0, 0) {
		t.Error("it is asked about again, though the server has answered")
	}
	// The mark that the server is silent is taken back soon.
	cs.NoAnswer = true
	if !due(livenessSuspectRecheck, 0, 0) {
		t.Error("bytes come back, and the connection still says that nothing does")
	}
}

// A laptop shut and opened an hour later used to come back to two failed
// checks and a switch to another server. What says so is the time since the
// computer was started, and not the clock, which a correction moves.
func TestAMachineThatWasAwayIsNoticed(t *testing.T) {
	now := osutil.SinceBoot()
	for _, c := range []struct {
		name      string
		ago, took time.Duration // began so long ago, and takes at most
		want      bool
	}{
		{"an ordinary wait", 2 * time.Second, 2 * time.Second, false},
		{"a slow one", 5 * time.Second, 2 * time.Second, false},
		{"asleep for an hour", time.Hour, 2 * time.Second, true},
		{"the process itself was frozen", 30 * time.Second, 2 * time.Second, true},
		{"a check of a dead server, which takes as long as its timeouts allow", 16 * time.Second, 20 * time.Second, false},
	} {
		if gap, away := sleptThrough(now-c.ago, c.took); away != c.want || gap < c.ago {
			t.Errorf("%s: %v, away %v, want %v", c.name, gap, away, c.want)
		}
	}
}

func TestTheTimeSinceBootRuns(t *testing.T) {
	a := osutil.SinceBoot()
	time.Sleep(60 * time.Millisecond)
	if d := osutil.SinceBoot() - a; a <= 0 || d < 30*time.Millisecond || d > 5*time.Second {
		t.Errorf("%v since boot, and %v in 60 ms", a, d)
	}
}
