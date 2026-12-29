package core

import (
	"context"
	"time"
)

// The connection that is up while AUTO is off: whether its server still answers.

// watchIdle is the health check for a connection AUTO does not manage.
//
// The engine can be perfectly healthy while the server behind it has stopped
// answering, and the panel went on saying "connected" while a check-my-IP page
// showed the user's own address. Losing a connection silently is bad in proxy
// mode and worse in TUN mode, where the machine's whole route points at a tunnel
// that swallows traffic. An engine that exits is noticed at once, by other means
// (watchSession); this is for the one that lives on with nobody at the far end.
//
// It acts on what AUTO leaves a server for — the same check, the same interval,
// the same number of failures in a row, only further apart, because the cost of
// being wrong is a connection the user is happily using. There is nowhere to
// move to, so the connection ends and says so.
func (s *autoSupervisor) watchIdle() {
	cs := s.cm.snap()
	if cs.Status != ConnConnected {
		return
	}
	settingsMu.RLock()
	closes, threshold := appSettings.WatchConnection, autoThresholdLocked()
	settingsMu.RUnlock()
	if !closes {
		s.noticeSilence(cs)
		return
	}
	s.again = checkAgainIdle
	if !s.health.due(cs, s.cm, s.again) {
		return
	}
	verdict, _, why := s.health.check(context.Background(), cs, s.cm, checkWithin, nil)
	switch verdict {
	case linkUnknown:
		return
	case linkAlive:
		s.health.fails = 0
		return
	}
	s.health.fails++
	vlog("warning", "health probe failed (%d/%d) for %s: %s", s.health.fails, threshold, cs.EntryName, why)
	if s.health.fails < threshold {
		return
	}
	s.health.fails = 0
	// What the user is told depends on what is true now: with the firewall block
	// held the connection is gone but the machine is not back on its ordinary
	// network. In a notification too, as the window is often in the tray.
	blocked := trafficHeldNow()
	desktopNotify("Vair", notifyServerGone(cs.EntryName, blocked))
	reason := "the server stopped responding"
	if !blocked {
		reason += " — connection closed"
	}
	connectionLost(reason, sameSession(cs))
}

// silentServerRecheck is how often a connection that looks silent is checked.
const silentServerRecheck = time.Minute

// noticeSilence is what is left of the health check while it is switched off.
// Not a check every fifteen seconds and not a teardown — the switch is off
// because dropping a connection on a check is a decision the user has not made —
// but the free evidence of the byte counters: bytes leaving with nothing coming
// back. Then a check, at most once a minute, and another right after it, to be
// sure, and if the server is silent the connection bar says so, once with a
// notification, until it answers. Bytes that come back only have it asked: they
// can be a site's that goes around the VPN (hint). A dead server used to read
// "connected" for as long as anyone looked.
func (s *autoSupervisor) noticeSilence(cs ConnState) {
	s.health.follow(cs)
	switch s.health.hint(s.cm) {
	case livenessAlive:
		if cs.NoAnswer && time.Since(s.health.asked) >= livenessSuspectRecheck {
			s.health.check(context.Background(), cs, s.cm, checkWithin, nil) // takes the mark back
		}
	case livenessSuspect:
		if cs.NoAnswer || time.Since(s.health.asked) < silentServerRecheck {
			return
		}
		silent := func() bool {
			v, _, _ := s.health.check(context.Background(), cs, s.cm, checkWithin, nil)
			return v == linkDead
		}
		if silent() && silent() && markNoAnswer(s.cm, cs.Session, true) {
			vlog("warning", "%s: the server is not answering — the connection is still up; \"Disconnect when the server stops answering\" closes such a connection, AUTO moves to another server", cs.EntryName)
			desktopNotify("Vair", notifyServerSilent(cs.EntryName))
		}
	}
}
