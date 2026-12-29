package core

import (
	"sync"
	"time"

	"vair/internal/leakcheck"

	"vair/internal/killswitch"
)

// When the leak check runs and what its answer means for the session that is up;
// the check itself is internal/leakcheck's.
//
// It is only run where something claims to hold traffic in, and it tests what
// is claimed: every packet under a kill-switch or a block of ours, and DNS
// under leak protection in TUN, which holds lookups in by itself — the engine's
// DNS filter, not the kill-switch. That second half used to go untested: a
// session with protection on and the kill-switch off was "does not apply",
// and the adapter trace that found Windows asking the provider's resolver in
// parallel was the first anyone knew of it. Proxy mode without its
// kill-switch never claimed to stop other programs, so there is nothing there
// to test.

// Why the check does not apply, per mode. It tests a promise to hold traffic
// in, and these sessions make none.
const (
	leakWhyProxy = "Proxy mode without its kill-switch does not hold other programs in: those not set to use the proxy go out directly by design, so there is nothing to test. Turn on the proxy kill-switch to have it checked."
	leakWhyTUN   = "Without TUN DNS leak protection the names of the sites behind the tunnel go to the system resolver, outside it, by design, so there is nothing to test. Turn DNS leak protection on to have it checked."
)

// leakClaimOf reads the claim of the session cm is running. Leak protection is
// the session's own — a change reaches the next connection, not this one —
// while the kill-switch and a standing block act on the running session at once.
func leakClaimOf(cm *connManager, mode ConnMode) leakcheck.Claim {
	if killswitch.Standing() {
		return leakcheck.Claim{Traffic: true, DNS: true}
	}
	if killswitch.SessionHeld() {
		// The session's own block: the proxy kill-switch's, or the TUN one —
		// which goes up the moment the switch allows it, also in a session
		// started without leak protection. That session said "Kill-switch: on,
		// blocking everything outside the tunnel" and "leak check: does not
		// apply" side by side.
		return leakcheck.Claim{Traffic: true, DNS: true}
	}
	if mode != ModeTUN {
		// The proxy kill-switch switched on with its block not up is a promise
		// too, and one that is not kept.
		broken := cm != nil && gapOf(cm.snap().Gaps, gapKillSwitch) != ""
		return leakcheck.Claim{Traffic: broken, DNS: broken}
	}
	protect := dnsLeakProtectionEnabled()
	if cm != nil {
		cm.mu.Lock()
		if f := cm.startedWith; f != nil {
			protect = f.LeakProtect
		}
		cm.mu.Unlock()
	}
	return leakcheck.Claim{Traffic: protect && killSwitchEnabled(), DNS: protect}
}

var leakState struct {
	sync.Mutex
	last leakcheck.Result
	run  uint64 // the latest check started; see newLeakRun
}

func setLeakResult(r leakcheck.Result) {
	r.At = time.Now()
	leakState.Lock()
	leakState.last = r
	leakState.Unlock()
}

// newLeakRun numbers a check. A later one — a kill-switch switched again, a new
// session — supersedes a check still probing, whose answer is then dropped: the
// switch turned on started a probe, the switch turned off a few seconds later
// said "does not apply", and the first probe came back and wrote "passed" over
// it about a block that was gone.
func newLeakRun() uint64 {
	leakState.Lock()
	defer leakState.Unlock()
	leakState.run++
	return leakState.run
}

// setLeakResultOf records a result only while its check is still the latest.
func setLeakResultOf(run uint64, r leakcheck.Result) bool {
	r.At = time.Now()
	leakState.Lock()
	defer leakState.Unlock()
	if leakState.run != run {
		return false
	}
	leakState.last = r
	return true
}

func lastLeakResult() leakcheck.Result {
	leakState.Lock()
	defer leakState.Unlock()
	if leakState.last.Verdict == "" {
		return leakcheck.Result{Verdict: leakcheck.NotRun}
	}
	return leakState.last
}

// leakCheckApplies says whether this session claims to hold anything in.
func leakCheckApplies(mode ConnMode) bool {
	return leakClaimOf(state.conn, mode).Any()
}

// leakCheckDelay is how long after "connected" the probe goes out: long enough
// for the routes and the filters of a fresh tunnel to settle, short enough to
// tell the user while they are still looking.
const leakCheckDelay = 5 * time.Second

// runLeakCheckAfterConnect runs one check for the session that just came up,
// and drops the answer if that session is gone by the time it arrives.
func runLeakCheckAfterConnect(cm *connManager, session uint64, mode ConnMode) {
	run := newLeakRun()
	notApply := func() {
		// The reason depends on the mode: this used to give the proxy-mode one
		// for a TUN session without its kill-switch too.
		why := leakWhyProxy
		if mode == ModeTUN {
			why = leakWhyTUN
		}
		setLeakResultOf(run, leakcheck.Result{Verdict: leakcheck.NotApply, Detail: why, Note: why})
	}
	if !leakClaimOf(cm, mode).Any() {
		notApply()
		return
	}
	setLeakResultOf(run, leakcheck.Result{Verdict: leakcheck.NotRun})
	time.Sleep(leakCheckDelay)
	if !sessionStillOurs(cm, session) {
		return
	}
	// Decided again after the wait. A check started by switching the proxy
	// kill-switch off still saw its block; the block was gone by the time the
	// probe went out, and the panel said "LEAK" about a session that claims
	// nothing — the same session reads "does not apply" when it starts that way.
	claim := leakClaimOf(cm, mode)
	if !claim.Any() {
		notApply()
		return
	}
	r := leakcheck.Probe(claim)
	if !sessionStillOurs(cm, session) || !setLeakResultOf(run, r) {
		return
	}
	switch r.Verdict {
	case leakcheck.Found:
		vlog("error", "leak check: %s — the protection is not holding traffic in", r.Detail)
		// Of a block that is not up the user has been told already.
		if gapOf(cm.snap().Gaps, gapKillSwitch) == "" {
			desktopNotify("Vair", notifyLeakFound(r.Note == leakcheck.FoundDNS))
		}
	case leakcheck.Passed:
		vlog("info", "leak check: %s", r.Detail)
	case leakcheck.Cannot:
		vlog("warning", "leak check: could not run — %s", r.Detail)
	}
}

// leakRowIfLive is the check as the session panel shows it: the verdict for
// the session that is running. With nothing connected there is no session to
// have checked, and the row says so rather than repeating an old answer.
func leakRowIfLive(live bool) SessionFactRow {
	if !live {
		return SessionFactRow{Label: "Leak check", Value: "not connected"}
	}
	r := lastLeakResult()
	return SessionFactRow{Label: "Leak check", Value: r.Verdict, Note: leakcheck.NoteOf(r)}
}

// recheckLeak brings the verdict in line with a kill-switch turned on or off
// during the session. On, the check runs for this session now rather than
// staying "does not apply" until the next connection; off, a "passed" about a
// protection that is gone is replaced.
func recheckLeak() {
	cm := state.conn
	cm.mu.Lock()
	session, mode, up := cm.state.Session, cm.state.Mode, cm.state.Status == ConnConnected
	cm.mu.Unlock()
	if up {
		go runLeakCheckAfterConnect(cm, session, mode)
	}
}

func notifyLeakFound(dns bool) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	switch {
	case dns && lang == "ru":
		return "Проверка утечек: DNS-запрос получил ответ мимо туннеля. Имена сайтов могут уходить провайдеру — подробности в журнале"
	case dns:
		return "Leak check: a DNS query was answered outside the tunnel. Site names can reach the provider — see the log"
	case lang == "ru":
		return "Проверка утечек: пакет вышел с этого компьютера мимо туннеля. Защита не удерживает трафик — подробности в журнале"
	}
	return "Leak check: a packet left this machine outside the tunnel. The protection is not holding traffic in — see the log"
}
