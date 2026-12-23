package core

import (
	"time"
	"vair/internal/history"
)

// What AUTO finds out about a server, written where the user and the ranking
// read it.

// autoNoteDeadConfig records that a config AUTO was connected to stopped
// carrying traffic.
//
// The health probe used to leave no trace anywhere: the row kept the "ok" from
// its last bulk ping, the measurement history never heard about the failure,
// and so the ranking went on offering the same dead server as its best
// candidate — pick it, watch it fail, switch away, come back a minute later.
// Writing the failure where a failed ping test would write it fixes both at
// once: the row drops out of the "answered last time" group until something
// re-tests it, and the history's success rate falls the way it would for any
// other failed check.
//
// Once per failover, not once per probe: the probe runs every fifteen seconds
// and folding all of that in would swamp a history built from occasional tests.
func autoNoteDeadConfig(cs ConnState) {
	autoNoteFailure(cs.ConnTab, cs.ConnRaw, "no traffic")
}

// autoNoteFailedAttempt records that AUTO tried this config and it did not come
// up — the engine never started, the tunnel never appeared, or it appeared and
// carried nothing.
//
// A failed attempt used to be written down nowhere the user could see: the
// candidate went on a cooldown inside the supervisor and its row kept the ping
// from its last bulk test. Opening the window then showed a healthy 80 ms next
// to a server the program had just refused to use — the two disagreed, and the
// row was the one being read.
func autoNoteFailedAttempt(c autoCand) {
	if c.entry == nil {
		autoNoteFailure("", c.raw, "did not connect")
		return
	}
	autoNoteFailureOn(c.entry, c.tabID, c.raw, "did not connect")
}

// autoNoteFailure marks the config identified by raw, looking the row up first.
func autoNoteFailure(tabHint, raw, why string) {
	if raw == "" {
		return
	}
	entry, tabID, _ := memEntryByRaw(tabHint, raw)
	if entry == nil {
		// The config is gone from every tab — no row to mark, but the history is
		// keyed by the config itself and still worth telling.
		history.RecordPing(hashBody(raw), 0, false)
		return
	}
	autoNoteFailureOn(entry, tabID, raw, why)
}

// autoNoteFailureOn writes the failure where a failed manual test writes it:
// the row, the persisted copy of it, and the measurement history.
func autoNoteFailureOn(entry *ConfigEntry, tabID, raw, why string) {
	entry.mu.Lock()
	entry.PingStatus = StatusFailed
	entry.Delay = -1
	entry.PingErr = why
	entry.mu.Unlock()
	if store != nil {
		// The same path a failed manual test takes: it persists the row AND folds
		// the failure into the history, once.
		mirrorPingResult(tabID, entry)
	} else {
		history.RecordPing(hashBody(raw), 0, false)
	}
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
	ms := rtt.Milliseconds()
	if ms < 1 {
		ms = 1 // a sub-millisecond link still answered; 0 means "no result"
	}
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
