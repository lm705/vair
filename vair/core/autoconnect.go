package core

import (
	"fmt"
	"sync/atomic"
	"time"
)

// autoWant is the auto-supervisor's desired-state flag: true means "we
// should be connected" (set on any user/auto connect and at startup when
// auto-connect-on-start is on), false means the user deliberately
// disconnected (suppresses auto-reconnect until the next manual connect or
// restart). It is intentionally NOT part of ConnState — that struct is
// wholesale-replaced on every transition, while this flag must persist
// across an engine death so failover can fire. See startAutoSupervisor.
var autoWant atomic.Bool

// autoManaged is true when the *current* connection was established by the
// supervisor (auto-connect/failover) rather than a user click. It gates the
// "honor the candidate pool while connected" switch: we may move an
// auto-chosen config to match a pool change, but must never yank a config the
// user picked by hand. Set false on every user connect, true when the
// supervisor connects.
var autoManaged atomic.Bool

// autoLiveRtt is the most recent live-probe round-trip in milliseconds for the
// connected config (0 = unknown / not probing). Surfaced in the Auto panel
// status so the user can see how fast the current link actually is. Updated by
// the supervisor on each health probe; reset to 0 on disconnect.
var autoLiveRtt atomic.Int64

// autoForce, set via /api/auto/switch ("Switch now"), asks the supervisor to
// run an immediate failover/connect on its next tick, bypassing the health
// threshold and the min-dwell gate. autoWake nudges the supervisor so it reacts
// within ~instant rather than waiting out its sleep.
var autoForce atomic.Bool
var autoWake = make(chan struct{}, 1)

// autoProbeNow asks the supervisor to run a health probe on its next tick
// instead of waiting out the full health interval. Set after a manual connect
// while auto is on, so the panel shows the just-connected config's live ping
// within ~2s rather than after one probe interval. Self-clearing in the loop.
var autoProbeNow atomic.Bool

// autoKick wakes the supervisor loop without blocking (buffered, drop-if-full).
func autoKick() {
	select {
	case autoWake <- struct{}{}:
	default:
	}
}

// autoKickSoon re-wakes the supervisor after a short delay. Used when a forced
// "Switch now" couldn't run *this* tick (actionMu held by another action, or
// the connection was mid connect/disconnect): instead of waiting the full 2s
// loop interval, we retry in ~150ms so the switch feels immediate once the
// blocking action clears. autoForce stays armed, so the next wake acts on it.
func autoKickSoon() {
	go func() {
		time.Sleep(150 * time.Millisecond)
		autoKick()
	}()
}

// ─────────────────────────── auto-connect / failover ──────────────────────
//
// A single long-lived supervisor goroutine (startAutoSupervisor) drives both
// auto-connect-on-start and failover. Each tick it reads AppSettings + the live
// ConnState and acts. It takes cm.actionMu via TryLock, so a user
// connect/disconnect always wins and the supervisor simply skips that tick.

// autoHealthInterval is the probe spacing for the connected-health check.
func autoHealthInterval() time.Duration {
	settingsMu.RLock()
	s := appSettings.AutoHealthSec
	settingsMu.RUnlock()
	if s <= 0 {
		s = 15 // the default the panel and the wiki state
	} else if s < 5 {
		s = 5
	}
	return time.Duration(s) * time.Second
}

// autoRecheckSoon is how long to wait after a FAILED probe before trying again,
// instead of the full interval.
//
// A server that has died usually keeps accepting connections — the socket opens,
// the handshake completes, and nothing comes back. Only a real request notices,
// and only two failures in a row are trusted enough to act on. At a 30-second
// interval that is a minute and a half of a tunnel that swallows everything
// while the app says "connected".
//
// Re-checking quickly after the first failure cuts that to seconds without
// doubling the probe traffic in the normal case, where there is no first
// failure to react to.
const autoRecheckSoon = 5 * time.Second

// probeSpacing is the wait before the next probe: the normal interval, or the
// short one when the last probe failed.
func probeSpacing(fails int) time.Duration {
	if fails > 0 {
		if soon := autoRecheckSoon; soon < autoHealthInterval() {
			return soon
		}
	}
	return autoHealthInterval()
}

// autoStillOn re-reads the toggle. Anything that loops for more than an instant
// has to ask again rather than trust the value it started with: the supervisor
// reads the setting once per tick and a single tick can span several connect
// attempts.
func autoStillOn() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.AutoConnect
}

// autoEffectiveMode is the mode AUTO connects in (resolveAutoMode).
func autoEffectiveMode() ConnMode {
	settingsMu.RLock()
	m, sel, last := appSettings.AutoMode, appSettings.SelectedMode, appSettings.LastConnectedMode
	settingsMu.RUnlock()
	// TUN without the rights it needs used to become proxy here, silently: no
	// TUN kill-switch, and every program that ignores the system proxy went out
	// directly while the setting said TUN. The supervisor now says so and does
	// not connect (autoNeedsAdmin).
	return resolveAutoMode(m, sel, last)
}

// autoNeedsAdmin is the mode auto-connect is set to — TUN — and the rights the
// program runs with — none to create a tunnel.
func autoNeedsAdmin(mode ConnMode) bool {
	return mode == ModeTUN && !tunAvailable()
}

// autoAdminNoted keeps the "TUN is not available" notice to once per time AUTO
// is switched on (SetAuto clears it) or the program starts.
var autoAdminNoted atomic.Bool

// autoNoteNeedsAdmin says why AUTO does not connect in TUN mode, with the way
// out that fits this copy (autoTUNMissing): administrator rights for a
// portable copy on Windows, the helper service for an installed one, the
// helper on Linux. Telling an installed copy to run as administrator sent
// people round the service the setup program put there for exactly this.
func autoNoteNeedsAdmin() {
	if autoAdminNoted.Swap(true) {
		return
	}
	state := autoTUNMissing()
	switch state {
	case "needs_service":
		vlog("warning", "auto: the connection mode is TUN and the Vair helper service is missing — auto-connect does not connect. Repair it in Settings → System, or set auto-connect's connection mode to proxy")
	case "needs_helper":
		vlog("warning", "auto: the connection mode is TUN and the helper is not installed — auto-connect does not connect. Install it from the TUN switch, or set auto-connect's connection mode to proxy")
	default:
		vlog("warning", "auto: the connection mode is TUN and Vair runs without administrator rights — auto-connect does not connect. Restart Vair as administrator, or set auto-connect's connection mode to proxy")
	}
	broadcastAuto(state, "", "", "")
	desktopNotify("Vair", notifyAutoNeedsAdmin(state))
}

func notifyAutoNeedsAdmin(state string) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	ru := lang == "ru"
	switch {
	case state == "needs_service" && ru:
		return "Авто-подключение не подключается: для режима TUN нужна служба Vair, а её нет. Восстановите её в «Настройки → Система» или выберите режим «Proxy» в окне AUTO"
	case state == "needs_service":
		return "Auto-connect is not connecting: TUN mode needs the Vair helper service, and it is missing. Repair it in Settings → System, or choose proxy mode in the AUTO window"
	case state == "needs_helper" && ru:
		return "Авто-подключение не подключается: для режима TUN нужна служба Vair. Установите её кнопкой у переключателя TUN или выберите режим «Proxy» в окне AUTO"
	case state == "needs_helper":
		return "Auto-connect is not connecting: TUN mode needs the helper. Install it with the button next to the TUN switch, or choose proxy mode in the AUTO window"
	case ru:
		return "Авто-подключение не подключается: для режима TUN нужны права администратора. Перезапустите Vair от имени администратора или выберите режим «Proxy» в окне AUTO"
	}
	return "Auto-connect is not connecting: TUN mode needs administrator rights. Restart Vair as administrator, or choose proxy mode in the AUTO window"
}

// resolveAutoMode is that order of preference, and nothing else.
//
// The AUTO setting first, because it is explicit. Then the proxy/tun pill on
// the main window — the one the user can see — because "follow the main window"
// means the control, not the history: the two disagree for as long as someone
// selects a mode without connecting in it, and AUTO used to bring servers up in
// TUN while every control on screen said proxy. The mode of the last session
// last, for a profile written before the pill was recorded.
func resolveAutoMode(auto, pill, last string) ConnMode {
	for _, m := range []string{auto, pill, last} {
		switch ConnMode(m) {
		case ModeProxy:
			return ModeProxy
		case ModeTUN:
			return ModeTUN
		}
	}
	return ModeProxy
}

func autoLabel(e *ConfigEntry) string {
	es := e.snap()
	if es.Name != "" {
		return es.Name
	}
	return fmt.Sprintf("#%d", es.Index)
}

// broadcastAuto pushes an auto_update SSE event so the panel + conn-bar badge
// can reflect the supervisor's activity. state ∈ {switching, connected,
// all_down}.
func broadcastAuto(stateStr, name, raw, reason string) {
	settingsMu.RLock()
	enabled := appSettings.AutoConnect
	settingsMu.RUnlock()
	state.broadcast(SSEEvent{Type: "auto_update", Payload: map[string]interface{}{
		"enabled":      enabled,
		"state":        stateStr,
		"current_name": name,
		"current_raw":  raw,
		"reason":       reason,
		"all_down":     stateStr == "all_down",
		"rtt_ms":       autoLiveRtt.Load(),
	}})
}

// autoSweepInFlight is true while autoConnectFromPool is working through its
// candidates.
//
// It exists for one decision made far from here: a session that fails its
// traffic check is torn down, and in proxy mode a teardown normally takes the
// system proxy with it. Between two candidates that would put the machine on
// its ordinary connection with its own address for a second or two — so while
// the sweep is still going the setting is left pointing at the local port,
// where applications get a refused connection instead of a direct route out.
// The sweep clears it itself once every candidate is spent.
var autoSweepInFlight atomic.Bool

// autoTryConnect connects to one candidate and verifies the live tunnel.
// Caller MUST hold cm.actionMu. Returns true only on a verified connection.
// gen is the sweep's (connPlan.connect).
func autoTryConnect(c autoCand, mode ConnMode, gen int64) bool {
	p, why := planConnection([]*ConfigEntry{c.entry}, c.tabID, mode)
	if why != "" {
		refused(c.entry, c.tabID, why)
		return false
	}
	if !p.connect(gen) {
		return false
	}
	// Give the freshly-started tunnel a moment to settle, then verify it
	// actually passes traffic (a config can "connect" yet not route).
	for attempt := 0; attempt < 2; attempt++ {
		time.Sleep(800 * time.Millisecond)
		if state.conn.snap().Status != ConnConnected || userConnGen.Load() != gen {
			return false
		}
		// Alive-only at connect time: never reject a slow-but-working config
		// here, or failover could get stuck when every candidate is slow.
		// The latency budget is enforced separately by the live monitor.
		if alive, rtt := probeLiveTunnel(state.conn); alive {
			// Publish THIS config's live RTT immediately so the panel shows the
			// new config's ping right after a switch, instead of lingering on
			// the previous (often slow) config's stale value — and put it on the
			// row too, which is where the user looks after a switch.
			autoLiveRtt.Store(rtt.Milliseconds())
			autoNoteLivePing(state.conn.snap(), rtt)
			return true
		}
	}
	return false
}

// autoCandidatesForConnect is the ranked list to actually try, with the
// cooldowns treated as advice rather than as a lock.
//
// A pause is stamped on a config that just failed and doubles each time, up to
// half an hour. That is right when one server is flapping and wrong when the
// network was down: every candidate failed, every candidate is now paused, and
// AUTO would sit doing nothing for as long as the longest pause — after the
// connection came back. "Switch now" walked the same list, so it became a
// button that did nothing at all.
//
// So when the pauses exclude everything, they are ignored for this attempt and
// the same ranked order is tried anyway. Nothing else changes: the pauses still
// keep a flapping server out of the way while there is anything else to pick.
func autoCandidatesForConnect(pool []string, excludeRaw string, cooldown map[string]time.Time) []autoCand {
	cands := autoCandidates(pool, excludeRaw, cooldown)
	if len(cands) > 0 || len(cooldown) == 0 {
		return cands
	}
	if cands = autoCandidates(pool, excludeRaw, nil); len(cands) > 0 {
		vlog("info", "auto: every candidate is cooling down — trying them anyway")
	}
	return cands
}

// autoConnectFromPool tries pool candidates in order until one connects and
// verifies. preferRaw (if set & present) is tried first; excludeRaw is skipped.
// At most autoMaxAttempts are tried per sweep — cooled-down failures fall out
// so subsequent sweeps advance through the rest of the pool. Caller MUST hold
// cm.actionMu. gen is userConnGen from before the caller looked at the state: a
// connect or disconnect by the user since then ends the sweep — theirs is next,
// and what is left of the attempt under way is for it to replace. Returns true
// on success.
func autoConnectFromPool(gen int64, pool []string, preferRaw, excludeRaw string, mode ConnMode, reason string, cooldown map[string]time.Time, backoff map[string]time.Duration) bool {
	const autoMaxAttempts = 8
	overtaken := func() bool { return userConnGen.Load() != gen }
	if overtaken() {
		return false
	}
	// While this runs, a failed candidate's teardown leaves the system proxy
	// pointed at the local port (see autoSweepInFlight); when it ends without a
	// connection, there is nothing left to point at and it comes off.
	autoSweepInFlight.Store(true)
	defer func() {
		autoSweepInFlight.Store(false)
		if state.conn.snap().Status != ConnConnected && !overtaken() {
			dropSystemProxy()
		}
	}()
	cands := autoCandidatesForConnect(pool, excludeRaw, cooldown)
	if len(cands) == 0 {
		broadcastAuto("all_down", "", "", "no candidates")
		vlog("warning", "auto: no eligible config in pool")
		return false
	}
	if preferRaw != "" {
		for i := range cands {
			if cands[i].raw == preferRaw {
				// Only jump the last-connected config to the front if it actually
				// passed its ping (rank 0). If its fresh ping failed/timed out
				// (rank 2) or it's untested (rank 1), DON'T prefer it — leave it in
				// sorted position so AUTO connects to the fastest working config
				// instead of stubbornly retrying a dead "last" config.
				if cands[i].rank == 0 {
					c := cands[i]
					cands = append(cands[:i], cands[i+1:]...)
					cands = append([]autoCand{c}, cands...)
				}
				break
			}
		}
	}
	// Clear the previous config's live RTT so the "switching" broadcasts (and any
	// failed attempt) don't keep showing the old config's ping. autoTryConnect
	// republishes the real value once the new config verifies.
	autoLiveRtt.Store(0)
	for i, c := range cands {
		if i >= autoMaxAttempts {
			vlog("warning", "auto: tried %d candidates without success; will retry", autoMaxAttempts)
			return false
		}
		// The user turned AUTO off while we were working through the list. Each
		// attempt is a full connect, so without this check switching off could be
		// followed by up to eight more connections — the switch kept flipping
		// configs for the better part of a minute after being turned off, which
		// reads as the toggle not working.
		if !autoStillOn() {
			vlog("info", "auto: switched off mid-attempt — stopping")
			return false
		}
		name := autoLabel(c.entry)
		broadcastAuto("switching", name, c.raw, reason)
		vlog("info", "auto: trying %s (%s)", name, mode)
		clearFailureBlame()
		if autoTryConnect(c, mode, gen) {
			// The cooldown is over — it connected. The BACKOFF is not cleared here
			// on purpose: "connected" means one probe passed a second after the
			// tunnel came up, and a server that comes up and dies twenty seconds
			// later used to have its escalation wiped on every attempt, so its
			// pause never grew past the first thirty seconds and AUTO returned to
			// it every couple of minutes for as long as it kept half-working. The
			// supervisor clears it once the connection has actually lasted.
			delete(cooldown, c.raw)
			autoManaged.Store(true) // supervisor owns this connection
			broadcastAuto("connected", name, c.raw, reason)
			vlog("info", "auto: connected → %s (%s)", name, reason)
			return true
		}
		if overtaken() {
			vlog("info", "auto: the user connects or disconnects — stopping")
			return false
		}
		autoBumpCooldown(c.raw, cooldown, backoff)
		// Say so on the row as well as in the cooldown map, which only the
		// supervisor can see. Not when AUTO has just been switched off, though:
		// an attempt cut short by the user says nothing about the config, and a
		// row marked failed there is a lie the ranking would then act on.
		// Nor when the failure was ours: a session that came up and carried
		// nothing while our own firewall block was standing says nothing about
		// the server, and the ranking must not act on it either.
		if autoStillOn() && !failureWasOurs() {
			autoNoteFailedAttempt(c)
		}
		vlog("warning", "auto: %s did not work, trying next", name)
		// TUN settle gap: each failed TUN attempt tore down a WinTUN adapter and
		// rewrote the default route. removeTUNAdapter() returns before Windows
		// finishes releasing the device, so firing the next TUN create immediately
		// can race the kernel (transient "adapter busy") and churns system routing
		// in a burst. A brief pause between attempts lets the adapter/route settle.
		// Proxy mode has no adapter, so it needs no delay and stays fast.
		if mode == ModeTUN && i < len(cands)-1 {
			time.Sleep(1200 * time.Millisecond)
		}
	}
	// Every candidate failed. That almost always means a local/network-wide
	// outage rather than each config being individually bad — so the cooldowns
	// we just stamped are misleading and would make the *next* sweep skip the
	// genuinely-fastest configs and land on a slower one. Clear them so the next
	// attempt starts clean and re-tries the fastest config first.
	for k := range cooldown {
		delete(cooldown, k)
	}
	for k := range backoff {
		delete(backoff, k)
	}
	publishCooldowns(cooldown)
	broadcastAuto("all_down", "", "", "all candidates failed")
	vlog("warning", "auto: all candidates in pool failed")
	return false
}

// startAutoSupervisor is the single goroutine that drives auto-connect and
// failover. Launched once at startup (both startup paths). It does nothing
// while AutoConnect is off (no probing overhead).
func startAutoSupervisor() {
	cm := state.conn
	failCount := 0
	// The watchdog's own counters, kept apart from failCount so switching AUTO on
	// and off does not carry evidence from one regime into the other.
	idleFails := 0
	// The system-proxy guard rides this loop because it already runs whether
	// AUTO is on or off, and its own schedule is far slower than the tick.
	var proxyGuard proxyGuardState
	var lastIdleProbe time.Time
	// What the byte counters have already shown about the connection, kept
	// apart for the same reason the failure counters are: the two regimes must
	// not hand each other evidence.
	var live, idleLive livenessWatch
	// When the last wait began, for noticing that the machine slept through it.
	var lastTick time.Time
	var lastSwitch, lastProbe, nextRetry, lastTUNSwitch, lastSlowRetest time.Time
	cooldown := map[string]time.Time{}
	backoff := map[string]time.Duration{}
	// Read again on every pass below, like the threshold and the latency
	// budget: read once here, a changed "Minimum time on a server" waited for
	// the next start of the program.
	minDwell := autoMinDwell()
	// When over budget but already on the fastest available config, re-test the
	// pool no more often than this — enough to promote a faster config once one
	// appears, without spamming test traffic while stuck on a uniformly-slow net.
	const slowRetestEvery = 30 * time.Second
	// Hard floor between *TUN* switches, regardless of which path triggers them
	// (forced "Switch now", pool change, or failover). Recreating the WinTUN
	// adapter + flipping the default route in a tight burst can disrupt
	// system-wide networking; this bounds the cadence. Proxy switches are cheap
	// and are not gated. tunSwitchTooSoon() reports when we're inside the floor.
	const tunSwitchFloor = 4 * time.Second
	tunSwitchTooSoon := func(mode ConnMode) bool {
		return mode == ModeTUN && !lastTUNSwitch.IsZero() && time.Since(lastTUNSwitch) < tunSwitchFloor
	}

	for {
		// Measured across the WAIT, not across the whole round. The round also
		// contains a health probe, and a probe against a server that has
		// stopped answering takes as long as its timeouts allow — eight to ten
		// seconds. Measured end to end, that read as "the machine was away for
		// 10s", and the counters were wiped every time: the log filled with
		// "health probe failed (1/2)" over and over, the count never reached
		// two, and the dead server was never swapped out. The one thing the
		// supervisor exists for was undone by its own slowness.
		lastTick = time.Now()
		select {
		case <-time.After(2 * time.Second):
		case <-autoWake: // "Switch now" or similar — react without waiting
		}

		// A shut laptop opened an hour later arrives here with every timer
		// fired at once and a measurement an hour old. Nothing from before the
		// gap describes the connection now, and treating it as evidence cost
		// the user a working tunnel: two probes that "failed" while the machine
		// was away, and a switch to another server on waking.
		now := time.Now()
		wallGap := now.Round(0).Sub(lastTick.Round(0))
		if clockJumped(wallGap, now.Sub(lastTick), 2*time.Second) {
			failCount, idleFails = 0, 0
			lastProbe, lastIdleProbe = time.Time{}, time.Time{}
			live.reset()
			idleLive.reset()
			vlog("info", "the machine was away for %s — health counters start again", wallGap.Round(time.Second))
			continue
		}

		settingsMu.RLock()
		on := appSettings.AutoConnect
		// Auto-switch (failover while connected) is no longer a separate toggle:
		// it's an intrinsic part of auto-connect, always on when the feature is on.
		sw := on
		threshold := appSettings.AutoFailThreshold
		maxLat := appSettings.AutoMaxLatencyMs
		// Tried first only when the user asked for it (AutoPreferLast); by
		// default the first connection goes to the top of the ranking.
		lastRaw := ""
		// Not after a chain: its last raw is the exit server, and connecting that
		// one alone put a single hop in place of the route that was built —
		// the substitution auto-connect refuses everywhere else. The ranking
		// decides instead.
		if appSettings.AutoPreferLast && len(appSettings.LastConnectedChain) <= 1 {
			lastRaw = appSettings.LastConnectedRaw
		}
		settingsMu.RUnlock()
		minDwell = autoMinDwell()
		guardSystemProxy(&proxyGuard)

		if !on {
			failCount = 0
			autoForce.Store(false) // don't carry a stale force into re-enable
			// AUTO being off does not make a dead tunnel less dead. Nothing else
			// in the app looks: the engine process can be perfectly healthy while
			// the server behind it has stopped answering, and the connection panel
			// went on saying "connected" while every request left through the
			// user's real address. The probe is the same one AUTO trusts enough to
			// abandon a config over, and it runs on the same interval; the only
			// difference is what happens at the end, since there is no pool to
			// switch to.
			watchIdleConnection(cm, &idleFails, &lastIdleProbe, &idleLive)
			continue
		}
		// Set to TUN with no rights to create a tunnel: auto-connect cannot do its
		// job, says so once, and the connection is watched as with AUTO off.
		if autoNeedsAdmin(autoEffectiveMode()) {
			failCount = 0
			autoForce.Store(false)
			autoNoteNeedsAdmin()
			watchIdleConnection(cm, &idleFails, &lastIdleProbe, &idleLive)
			continue
		}
		// The mode was changed to proxy (or the rights arrived): take the notice
		// off the panel rather than leave it until the next connection.
		if autoAdminNoted.Swap(false) {
			broadcastAuto("idle", "", "", "")
		}
		// Back under AUTO's own supervision: forget what the off-mode watchdog saw.
		idleFails, lastIdleProbe = 0, time.Time{}
		idleLive.reset()
		// A pending "Switch now" request. Consumed by whichever branch acts on
		// it; left armed while a transient connect/disconnect settles.
		forced := autoForce.Load()
		if threshold < 1 {
			threshold = 2
		}
		pool := autoPool()
		mode := autoEffectiveMode()
		probeEvery := autoHealthInterval()

		gen := userConnGen.Load()
		cs := cm.snap()
		switch cs.Status {
		case ConnConnecting, ConnDisconnecting:
			// Transient — wait for it to settle. But if a "Switch now" is pending,
			// retry soon rather than waiting the full 2s tick, so it fires the
			// instant the connect/disconnect finishes.
			if forced {
				autoKickSoon()
			}
		case ConnConnected:
			// "Switch now" — leave the current config (cooled down so we don't
			// bounce straight back) and grab the next-best, ignoring threshold
			// and min-dwell. Works for user- and auto-owned connections alike.
			// "Switch now" with nothing in the pool is spent here, not kept: left
			// armed, it fired whenever the pool next had configs — minutes or
			// hours later — and took a connection the user had made by hand.
			if forced && !autoPoolHasEntries(pool) {
				autoForce.Store(false)
			}
			if forced && autoPoolHasEntries(pool) {
				// Respect the TUN switch floor even for a forced switch — but keep
				// autoForce armed and retry soon so it fires the moment the floor
				// clears (the user still gets their switch, just not a churn burst).
				if tunSwitchTooSoon(mode) {
					autoKickSoon()
					continue
				}
				if cm.actionMu.TryLock() {
					autoForce.Store(false)
					autoBumpCooldown(cs.ConnRaw, cooldown, backoff)
					vlog("info", "auto: manual switch from %s", cs.EntryName)
					// The teardown happens inside the connect below, so the reason
					// has to be left here or the log records the default and every
					// "Switch now" reads as an ordinary disconnect.
					noteSessionEndReason("switched by hand")
					ok := autoConnectFromPool(gen, pool, "", cs.ConnRaw, mode, "manual switch", cooldown, backoff)
					cm.actionMu.Unlock()
					failCount = 0
					lastProbe = time.Now()
					if ok {
						lastSwitch = time.Now()
						if mode == ModeTUN {
							lastTUNSwitch = time.Now()
						}
					} else {
						nextRetry = time.Now().Add(probeEvery)
					}
				} else {
					// actionMu held by a user connect/disconnect or a probe — retry
					// shortly instead of waiting out the 2s loop. autoForce stays set.
					autoKickSoon()
				}
				continue
			}
			// Honor the candidate pool. If the user changed the selected tabs
			// while *auto* is keeping us connected to a config that's no longer
			// in the pool, switch to one that is. Applies whether or not
			// auto-switch-on-failure is on (picking tabs must do something while
			// connected), but only for supervisor-owned connections — never
			// yank a config the user connected to by hand.
			if autoManaged.Load() && !autoConnInPool(cs, pool) && autoPoolHasEntries(pool) {
				if time.Since(lastSwitch) < minDwell {
					continue
				}
				if !cm.actionMu.TryLock() {
					continue
				}
				vlog("info", "auto: %s is no longer among the candidates (its tab was deselected, or its exclude filter hides it) — switching", cs.EntryName)
				noteSessionEndReason("auto: no longer among the candidates")
				ok := autoConnectFromPool(gen, pool, "", cs.ConnRaw, mode, "tabs changed", cooldown, backoff)
				cm.actionMu.Unlock()
				failCount = 0
				lastProbe = time.Now()
				if ok {
					lastSwitch = time.Now()
					if mode == ModeTUN {
						lastTUNSwitch = time.Now()
					}
				} else {
					nextRetry = time.Now().Add(probeEvery)
				}
				continue
			}
			// A manual connect requests an immediate probe so the panel shows the
			// just-connected config's live ping within ~2s. Honor it even when
			// auto-switch is off (it's display-only there) and regardless of the
			// probe interval.
			probeNow := autoProbeNow.CompareAndSwap(true, false)
			if !sw {
				failCount = 0
				// Still probe once for display if the user just connected manually.
				if probeNow {
					if alive, rtt := probeLiveTunnel(cm); alive {
						autoLiveRtt.Store(rtt.Milliseconds())
						autoNoteLivePing(cs, rtt)
						broadcastAuto("health", cs.EntryName, cs.ConnRaw, "")
					} else {
						autoLiveRtt.Store(0)
					}
				}
				continue
			}
			// What the traffic already says, before spending a probe on the
			// question. Bytes coming back are proof; bytes going out with
			// nothing coming back are the failure itself, caught sooner than
			// the interval would have caught it.
			up, down := cm.bytes()
			hint := live.look(cs.ConnRaw, up, down, time.Now())
			// Once a probe has failed, the counters stop being evidence.
			//
			// They were, and it cost the feature its point. A failed probe is
			// not a silent one: it opens a connection, and a server that accepts
			// and then answers nothing useful — a REALITY handshake, a tiny
			// response, an error page — still sends bytes back through the
			// counting relay. The next tick read those bytes as "traffic is
			// flowing", cleared the failure count and put the next probe two
			// minutes away: the log repeated "health probe failed (1/2)", the
			// count never reached two, and a dead server was never left.
			//
			// Bytes are excellent evidence that a link works; they are no
			// evidence at all once something has said it does not. From the
			// first failure until a probe succeeds, only probes count.
			if failCount > 0 {
				hint = livenessUnknown
			}
			switch hint {
			case livenessAlive:
				failCount = 0
				if !probeNow && time.Since(lastProbe) < livenessQuietProbe {
					continue
				}
			case livenessSuspect:
				if !probeNow && time.Since(lastProbe) < livenessSuspectRecheck {
					continue
				}
			default:
				// Same reasoning as the idle watchdog: after a failed probe,
				// look again in seconds rather than waiting out the interval.
				if !probeNow && time.Since(lastProbe) < probeSpacing(failCount) {
					continue
				}
			}
			lastProbe = time.Now()
			alive, rtt := probeLiveTunnel(cm)
			if alive {
				autoLiveRtt.Store(rtt.Milliseconds())
				autoNoteLivePing(cs, rtt)
			} else {
				autoLiveRtt.Store(0)
			}
			// Not for a chain. Two servers in a row are slower than one, and the
			// only thing auto-connect does with a chain is end it: a working chain
			// over the budget was closed as "stopped responding" whenever any
			// single server in the pool was faster. A chain is left only when it
			// stops answering.
			overBudget := alive && maxLat > 0 && rtt > time.Duration(maxLat)*time.Millisecond && len(cs.ChainRaws) <= 1
			if alive && !overBudget {
				failCount = 0
				live.answered()
				// It has held for longer than the minimum stay, so whatever was
				// wrong with it before is over: forget the escalating pause. This
				// is the only place it is forgiven — connecting is not enough,
				// staying up is.
				if time.Since(lastSwitch) > minDwell {
					delete(backoff, cs.ConnRaw)
				}
				// Refresh the panel with the live latency of a healthy link.
				broadcastAuto("health", cs.EntryName, cs.ConnRaw, "")
				continue
			}
			// A dead probe counts as a failure (any working config beats a broken
			// one). An over-budget-but-alive probe also counts, but the guard below
			// keeps us from downgrading to an equal/worse config on a latency spike.
			failCount++
			reason := "probe failed"
			if overBudget {
				reason = fmt.Sprintf("too slow %dms", rtt.Milliseconds())
				// Past the threshold but inside the minimum stay, the count keeps
				// climbing (3/2, 4/2 …) with no switch; say why, or it reads as
				// AUTO ignoring its own threshold.
				hold := ""
				if failCount >= threshold && time.Since(lastSwitch) < minDwell {
					hold = fmt.Sprintf(" — staying for the minimum time on a server, %ds left", int((minDwell-time.Since(lastSwitch)).Seconds())+1)
				}
				vlog("warning", "auto: %s too slow (%dms > %dms) (%d/%d)%s", cs.EntryName, rtt.Milliseconds(), maxLat, failCount, threshold, hold)
			} else {
				vlog("warning", "auto: health probe failed (%d/%d) for %s", failCount, threshold, cs.EntryName)
			}
			if failCount < threshold {
				continue
			}
			if overBudget {
				// Slow-but-alive path. The min-dwell only gates THIS case: it stops a
				// transient latency spike from flapping us off a working config. A DEAD
				// probe skips this whole block and switches the moment the threshold is
				// hit, so a broken link never has to wait out the dwell (the
				// "health probe failed 3/2, 4/2 … no switch" the user reported).
				if time.Since(lastSwitch) < minDwell {
					continue
				}
				// When the connected config is still in the refreshed pool, only switch
				// if the pool holds a genuinely FASTER candidate than the current live
				// latency — never flap to an equal/worse one; stay put and kick a
				// throttled background re-test so the next tick re-ranks on fresh data.
				// But if the connected config has DROPPED OUT of the pool (a list
				// refresh removed it while the tunnel stayed up), there's no in-list
				// metric to compare against, so fall through and switch to the fastest
				// available rather than re-testing forever waiting for something faster
				// than a config that's gone (the "France vanished, tests run nonstop"
				// report).
				if autoConnRawPresent(pool, cs.ConnRaw) && !autoHasFasterCandidate(pool, cs, cooldown) {
					failCount = 0
					broadcastAuto("health", cs.EntryName, cs.ConnRaw, "slow but best")
					if atomic.LoadInt32(&autoPingRunning) == 0 && time.Since(lastSlowRetest) > slowRetestEvery {
						lastSlowRetest = time.Now()
						go autoTestTabs(pool, rankModeUsesSpeed())
					}
					continue
				}
			}
			// A chain is not replaced, it is ended.
			//
			// AUTO picks one config out of a pool; a chain is a route the user
			// built by hand — through this country, then that one — and there is
			// nothing in the pool to rebuild it from. Switching would hand back a
			// single hop in its place: still "connected", quietly weaker than what
			// was asked for, and easy not to notice. So the session ends and says
			// why, the same ending the watch gives when there is nowhere to move.
			if len(cs.ChainRaws) > 1 {
				failCount = 0
				blocked := trafficHeldNow()
				desktopNotify("Vair", notifyChainGone(cs.EntryName, blocked))
				why := "the chain stopped responding"
				if !blocked {
					why += " — connection closed (auto-connect does not rebuild a chain)"
				}
				noteSessionEndReason("auto: " + reason)
				connectionLost(why, sameSession(cs))
				// And it stays ended: without this the next tick would find an idle
				// connection with the intent still armed and connect a single config
				// anyway — the same substitution by a longer route.
				autoWant.Store(false)
				vlog("warning", "auto: %s was a chain — ended rather than replaced with one hop", cs.EntryName)
				continue
			}
			// A faster candidate exists → switch to the fastest available below.
			// Pick the failover target by *fresh* ping ranking. If the pool has no
			// ping data (e.g. an auto-refresh just reset entries to "pending"),
			// autoCandidates falls back to tab order — which is the "switched to a
			// random config, not the fastest" the user reported. Re-ping first so
			// the sweep ranks by real delay, exactly like the manual "Switch now".
			// Safe to run while connected: each test spins up its own engine on
			// its own port, so it neither touches nor is touched by the live one.
			// Ping only, even in a speed mode: something has just gone down and
			// the pool has no order at all. A full speed pass would leave the
			// machine off the air for as long as it takes to measure every
			// candidate, and the slow-but-best branch above already kicks a
			// background sweep that measures what the mode ranks on.
			if !autoPoolHasPingData(pool) && atomic.LoadInt32(&autoPingRunning) == 0 {
				autoPingTabs(pool)
			}
			if !cm.actionMu.TryLock() {
				continue // user action in progress — yield
			}
			// Cool down the failing config so we don't immediately flap back.
			autoBumpCooldown(cs.ConnRaw, cooldown, backoff)
			// A dead link is a fact about the config; a slow one is not. Only the
			// first is written down — an over-budget probe means the server works
			// and something faster exists, which is not a failure to remember.
			if !alive {
				autoNoteDeadConfig(cs)
			}
			// The session log's row for the connection we are about to replace:
			// "auto: probe failed" / "auto: too slow 243ms", the same words the
			// panel and the log already use for the switch.
			noteSessionEndReason("auto: " + reason)
			ok := autoConnectFromPool(gen, pool, "", cs.ConnRaw, mode, reason, cooldown, backoff)
			cm.actionMu.Unlock()
			failCount = 0
			lastProbe = time.Now()
			if ok {
				lastSwitch = time.Now()
				if mode == ModeTUN {
					lastTUNSwitch = time.Now()
				}
			} else {
				nextRetry = time.Now().Add(probeEvery)
			}
		case ConnIdle, ConnError:
			// "Switch now" while disconnected = connect now: it arms intent and
			// skips the back-off timer so the next-best config comes up at once.
			if forced {
				autoForce.Store(false)
				autoWant.Store(true)
				nextRetry = time.Time{}
			}
			if !autoWant.Load() || time.Now().Before(nextRetry) {
				continue
			}
			if !autoPoolHasEntries(pool) {
				continue // entries not loaded yet (startup) — retry next tick
			}
			// Never connect mid-ping: if a candidate ping (enable / refresh /
			// startup) is in flight, wait for it so we pick the fastest config,
			// not whichever happens to come up first.
			if atomic.LoadInt32(&autoPingRunning) == 1 {
				continue
			}
			// First connect with no test data yet → test the whole pool now
			// (blocking) so the order is a real one. A config-list refresh
			// resets entries to "pending", which re-triggers this next pass.
			//
			// What is measured follows the ranking mode, as it does everywhere
			// else. After a restart in a speed mode this pinged and stopped, so
			// the first connection of the session — the one the mode exists to
			// decide — was made without a single speed measurement behind it.
			// Switching AUTO on has always run the full pass; a restart now does
			// the same. The failover path above deliberately does not: getting
			// back online beats measuring throughput first.
			if !autoPoolHasPingData(pool) {
				autoTestTabs(pool, rankModeUsesSpeed())
				if !autoWant.Load() {
					continue // user disconnected while we were pinging
				}
				if !autoPoolHasPingData(pool) {
					// Ping couldn't run (e.g. user bulk test busy) — retry
					// rather than connect to an unranked config.
					nextRetry = time.Now().Add(probeEvery)
					continue
				}
			}
			if !cm.actionMu.TryLock() {
				continue
			}
			// Re-check under the lock: the ping above can take several seconds,
			// during which the user may have connected by hand. Never connect
			// over a live/in-progress session, and respect a mid-ping manual
			// disconnect (autoWant cleared).
			if s := cm.snap().Status; (s != ConnIdle && s != ConnError) || !autoWant.Load() {
				cm.actionMu.Unlock()
				continue
			}
			ok := autoConnectFromPool(gen, pool, lastRaw, "", mode, "auto-connect", cooldown, backoff)
			cm.actionMu.Unlock()
			if ok {
				lastSwitch = time.Now()
				lastProbe = time.Now()
			} else {
				nextRetry = time.Now().Add(probeEvery)
			}
		}
	}
}
