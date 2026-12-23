package core

import (
	"testing"
	"time"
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
	if got := w.look(900, 400, t0.Add(9*time.Second)); got != livenessUnknown {
		t.Errorf("three seconds of it = %v, want unknown", got)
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

// A laptop shut and opened an hour later used to come back to two failed
// probes and a switch to another server. The clock says what happened: the
// world moved on and this loop did not.
func TestAMachineThatWasAwayIsNoticed(t *testing.T) {
	const tick = 2 * time.Second
	cases := []struct {
		name       string
		wall, mono time.Duration
		want       bool
	}{
		{"an ordinary tick", 2 * time.Second, 2 * time.Second, false},
		{"a slow tick", 3 * time.Second, 3 * time.Second, false},
		{"asleep for an hour: the clock ran, the process did not", time.Hour, 2 * time.Second, true},
		{"asleep for a minute", time.Minute, 2100 * time.Millisecond, true},
		{"the process itself was frozen", 30 * time.Second, 30 * time.Second, true},
		{"a clock correction of a few seconds is not a nap", 5 * time.Second, 2 * time.Second, false},
	}
	for _, c := range cases {
		if got := clockJumped(c.wall, c.mono, tick); got != c.want {
			t.Errorf("%s: wall %s / loop %s → %v, want %v", c.name, c.wall, c.mono, got, c.want)
		}
	}
}

// The supervisor's round is a wait and then some work, and only the wait is
// evidence about the world. A health probe against a server that has stopped
// answering runs for as long as its timeouts allow — ten seconds — and measured
// end to end that looked exactly like a machine coming back from sleep: the
// counters were wiped on every round, "health probe failed (1/2)" repeated
// forever, and the dead server was never swapped out.
func TestSlowWorkIsNotMistakenForSleep(t *testing.T) {
	const tick = 2 * time.Second
	// A round whose work took ten seconds: the wait itself was the two seconds
	// it asked for, and nothing was missed.
	if clockJumped(tick, tick, tick) {
		t.Error("an ordinary wait was read as a gap")
	}
	// The machine really slept: the wall clock ran on while the process did not.
	if !clockJumped(60*time.Second, tick, tick) {
		t.Error("an hour of sleep went unnoticed")
	}
	// And the process really was frozen through its own wait — a paused virtual
	// machine — which is the same news to a supervisor.
	if !clockJumped(30*time.Second, 30*time.Second, tick) {
		t.Error("a frozen process went unnoticed")
	}
}
