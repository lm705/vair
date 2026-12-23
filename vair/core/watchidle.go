package core

import (
	"context"
	"time"
)

// The connection that is up while AUTO is off: whether its server still answers.

// noticeSilentServer is what is left of the health check while it is off. Not a
// probe every fifteen seconds and not a teardown — the switch is off because
// dropping a connection on a probe is a decision the user has not made — but
// the free evidence of the byte counters: bytes leaving with nothing coming
// back. Then one probe (at most one a minute) to be sure, and if the server is
// silent the connection bar says so, once with a notification, until bytes come
// back. A dead server used to read "connected" for as long as anyone looked.
func noticeSilentServer(cm *connManager, live *livenessWatch, lastProbe *time.Time) {
	cs := cm.snap()
	if cs.Status != ConnConnected {
		live.reset()
		return
	}
	up, down := cm.bytes()
	switch live.look(cs.ConnRaw, up, down, time.Now()) {
	case livenessAlive:
		markNoAnswer(cm, cs.ConnRaw, false)
	case livenessSuspect:
		if cs.NoAnswer || time.Since(*lastProbe) < silentServerRecheck {
			return
		}
		*lastProbe = time.Now()
		if alive, _ := probeLiveTunnel(cm); alive {
			live.answered()
			markNoAnswer(cm, cs.ConnRaw, false)
			return
		}
		if markNoAnswer(cm, cs.ConnRaw, true) {
			vlog("warning", "%s: the server is not answering — the connection is still up; \"Disconnect when the server stops answering\" closes such a connection, AUTO moves to another server", cs.EntryName)
			desktopNotify("Vair", notifyServerSilent(cs.EntryName))
		}
	}
}

// silentServerRecheck is how often a connection that looks silent is probed.
const silentServerRecheck = time.Minute

// markNoAnswer sets the session's NoAnswer, for the session it was measured on
// only, and reports whether it changed.
func markNoAnswer(cm *connManager, raw string, on bool) bool {
	cm.mu.Lock()
	if cm.state.Status != ConnConnected || cm.state.ConnRaw != raw || cm.state.NoAnswer == on {
		cm.mu.Unlock()
		return false
	}
	cm.state.NoAnswer = on
	cm.mu.Unlock()
	state.broadcast(SSEEvent{Type: "conn_update", Payload: cm.snap()})
	return true
}

// watchIdleConnection is the health check for a connection AUTO is not managing.
//
// It answers the complaint that has no other answer in the app: the config
// stopped working, the engine stayed up, and the panel kept saying "connected"
// while a check-my-IP page showed the user's own address. Losing a connection
// silently is bad in proxy mode and worse in TUN mode, where the machine's
// whole route points at a tunnel that swallows traffic.
//
// It teams up with, rather than duplicates, the engine-death detection: a
// process that exits is noticed immediately and by other means. This covers the
// case where the process is alive and the far end is not.
//
// Deliberately conservative. It only ever acts on the same evidence AUTO uses to
// abandon a config — the same probe, the same interval, the same consecutive
// failure threshold — because the cost of being wrong is dropping a connection
// the user is happily using.
func watchIdleConnection(cm *connManager, fails *int, lastProbe *time.Time, live *livenessWatch) {
	settingsMu.RLock()
	watching := appSettings.WatchConnection
	settingsMu.RUnlock()
	if !watching {
		*fails = 0
		noticeSilentServer(cm, live, lastProbe)
		return
	}
	cs := cm.snap()
	if cs.Status != ConnConnected {
		*fails = 0
		live.reset()
		return
	}
	// A manual connect asks for an immediate probe so the panel can show the live
	// ping straight away; honour it here too, then fall back to the interval.
	probeNow := autoProbeNow.CompareAndSwap(true, false)
	up, down := cm.bytes()
	hint := live.look(cs.ConnRaw, up, down, time.Now())
	// After a failure the counters are not evidence: a failing probe's own
	// traffic is counted among them. See the supervisor for the whole story.
	if *fails > 0 {
		hint = livenessUnknown
	}
	switch hint {
	case livenessAlive:
		// The user's own traffic is crossing the tunnel and coming back, which
		// is a better answer than any probe. Still ask now and then, so the
		// live round-trip time on the panel does not go stale for a session.
		*fails = 0
		if !probeNow && time.Since(*lastProbe) < livenessQuietProbe {
			return
		}
	case livenessSuspect:
		// Bytes are leaving and nothing is coming back — exactly the failure
		// this watch exists for. Ask now instead of waiting out the interval
		// (but not at every tick: see livenessSuspectRecheck).
		if !probeNow && time.Since(*lastProbe) < livenessSuspectRecheck {
			return
		}
	default:
		if !probeNow && time.Since(*lastProbe) < probeSpacing(*fails) {
			return
		}
	}
	*lastProbe = time.Now()

	alive, rtt, why := probeLiveTunnelWhy(context.Background(), cm)
	if alive {
		*fails = 0
		live.answered()
		autoLiveRtt.Store(rtt.Milliseconds())
		autoNoteLivePing(cs, rtt)
		broadcastAuto("health", cs.EntryName, cs.ConnRaw, "")
		return
	}
	autoLiveRtt.Store(0)
	*fails++

	settingsMu.RLock()
	threshold := appSettings.AutoFailThreshold
	settingsMu.RUnlock()
	if threshold < 1 {
		threshold = 2
	}
	if why == "" {
		why = "no answer"
	}
	vlog("warning", "health probe failed (%d/%d) for %s: %s", *fails, threshold, cs.EntryName, why)
	if *fails < threshold {
		return
	}
	*fails = 0
	// No pool to move to — AUTO is off — so the only truthful thing left is to
	// stop claiming the connection exists. The window is often minimised to the
	// tray when this happens, so say it where it will be seen.
	// What the user is told depends on what is actually true now. With the
	// firewall block held, the connection is gone but the machine is NOT back on
	// its ordinary network — saying "connection closed" and leaving it there
	// would have them wondering why nothing loads.
	blocked := trafficHeldNow()
	desktopNotify("Vair", notifyServerGone(cs.EntryName, blocked))
	reason := "the server stopped responding"
	if !blocked {
		reason += " — connection closed"
	}
	connectionLost(reason, sameSession(cs))
}
