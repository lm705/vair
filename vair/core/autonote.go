package core

import (
	"fmt"
	"sync/atomic"
	"time"
	"vair/internal/history"
	"vair/internal/link"
)

// What AUTO finds out about a server, written where the user and the ranking
// read it.

// autoNoteFailure writes a server's failure down: a config AUTO was connected to
// has stopped carrying traffic, or one it tried has not come up.
//
// A failure used to leave no trace: the row kept the "ok" from its last bulk
// ping, the measurement history never heard of it, and the ranking went on
// offering the same dead server as its best candidate — pick it, watch it fail,
// switch away, come back a minute later. Written where a failed ping test
// writes it, the row drops out of the "answered last time" group until
// something tests it again, and the success rate falls the way it would for any
// other failed check.
//
// Once per failover, not once per check: they run every fifteen seconds, and
// folding all of that in would swamp a history built from occasional tests.
func autoNoteFailure(tabHint, raw, why string) {
	if raw == "" {
		return
	}
	entry, tabID, _ := memEntryByRaw(tabHint, raw)
	if entry == nil {
		// The config is gone from every tab — no row to mark, but the history is
		// keyed by the config itself and still worth telling.
		history.RecordPing(link.DedupHash(raw), 0, false)
		return
	}
	autoNoteFailureOn(entry, tabID, why)
}

// autoNoteFailureOn writes the failure where a failed manual test writes it:
// the row, the persisted copy of it, and the measurement history.
func autoNoteFailureOn(entry *ConfigEntry, tabID, why string) {
	entry.mu.Lock()
	entry.PingStatus = StatusFailed
	entry.Delay = -1
	entry.PingErr = why
	entry.mu.Unlock()
	recordResult(tabID, entry, testPing, true)
	state.broadcast(SSEEvent{Type: "entry_update", Payload: entryPayload(entry.snap()), Tab: tabID})
}

// autoNoteLivePing puts the live probe's round trip on the connected config's
// row, so the table shows what the link is doing now rather than what a bulk
// test measured an hour ago.
//
// The ROW only — never the measurement history, which is a set of comparable
// numbers and must stay one. A list ping is a best-of-three on a test engine of
// its own over an idle tunnel; this is one request through the tunnel the user
// is working over, and the two differ by tens of milliseconds for the same
// server (autoHasFasterCandidate keeps them apart for exactly that reason, and
// takes the live figure where the live figure is the question).
//
// Mixing them would have cost more than it gave: in the "steady" modes the
// connected config's average would climb towards its loaded-link figure, so the
// switch check would find a "faster candidate" more often than it should — and
// the inflated average would follow the config after the session ended. Nothing
// is lost by leaving it out: candidate sweeps do not skip the connected config,
// so its history keeps growing from measurements taken the same way as
// everyone else's.
func autoNoteLivePing(cs ConnState, rtt time.Duration) {
	if cs.ConnRaw == "" || rtt <= 0 {
		return
	}
	// A chain's round trip crosses every server in it. Written on the row of
	// the first, it replaced that server's own figure, and the ranking then
	// read the whole chain's delay as the first server's.
	if len(cs.ChainRaws) > 1 {
		return
	}
	ms := max(rtt.Milliseconds(), 1) // a sub-millisecond link still answered; 0 means "no result"
	entry, tabID, _ := memEntryByRaw(cs.ConnTab, cs.ConnRaw)
	if entry == nil {
		return
	}
	entry.mu.Lock()
	entry.PingStatus = StatusOK
	entry.Delay = ms
	entry.PingErr = ""
	entry.mu.Unlock()

	store.queueResult(tabID, entry) // the row, not the history
	state.broadcast(SSEEvent{Type: "entry_update", Payload: entryPayload(entry.snap()), Tab: tabID})
}

// noteLiveRTT is a round trip measured through the connection that is up: for
// the AUTO panel, and on the server's row.
func noteLiveRTT(cs ConnState, rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	autoLiveRtt.Store(max(rtt.Milliseconds(), 1))
	autoNoteLivePing(cs, rtt)
	broadcastAuto("health", cs.EntryName, cs.ConnRaw, "")
}

// ── what AUTO says ───────────────────────────────────────────────────────────

func autoLabel(e *ConfigEntry) string {
	es := e.snap()
	if es.Name != "" {
		return es.Name
	}
	return fmt.Sprintf("#%d", es.Index)
}

// broadcastAuto tells the window what AUTO is doing: switching, connected,
// health (a check of the connection), all_down, no_network, paused, idle, off,
// or what TUN lacks (autoTUNMissing).
func broadcastAuto(stateStr, name, raw, reason string) {
	state.broadcast(SSEEvent{Type: "auto_update", Payload: map[string]interface{}{
		"enabled":      AutoEnabled(),
		"state":        stateStr,
		"current_name": name,
		"current_raw":  raw,
		"reason":       reason,
		"rtt_ms":       autoLiveRtt.Load(),
	}})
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
