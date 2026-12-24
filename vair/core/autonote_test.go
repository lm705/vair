package core

import (
	"strings"
	"testing"
	"time"
	"vair/internal/history"
	"vair/internal/link"
)

func samplesFor(raw string) int {
	st, _ := history.For(link.DedupHash(raw))
	return int(st.Samples)
}

// What AUTO learns has to reach the table, or the two disagree and the table is
// the one being read. A candidate that would not come up used to leave its trace
// only in the supervisor's cooldown map: the row kept the ping from its last
// bulk test, so a server the program had just refused to use sat there showing
// 80 ms.
func TestAFailedAutoAttemptIsWrittenOnTheRow(t *testing.T) {
	const tab = "auto-note-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	PasteChunk(tab, configLines("AAA"))

	e, ok := memEntry(tab, 0)
	if !ok {
		t.Fatal("no entry to mark")
	}
	es := e.snap()
	autoNoteFailureOn(e, tab, "did not connect")

	got := e.snap()
	if got.PingStatus != StatusFailed || got.Delay != -1 {
		t.Errorf("row = %s/%d, want a failed ping", got.PingStatus, got.Delay)
	}
	if got.PingErr == "" {
		t.Error("the row says it failed but not what happened")
	}
	if samplesFor(es.Raw) != 1 {
		t.Errorf("history samples = %d, want the failure folded in once", samplesFor(es.Raw))
	}
}

// The live probe measures the tunnel the user is working over; a list ping
// measures an idle one from a test engine of its own. The row shows the first,
// the history is built from the second, and the two must not be mixed: the
// ranking compares them separately on purpose.
func TestTheLivePingUpdatesTheRowAndNotTheHistory(t *testing.T) {
	const tab = "auto-live-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	PasteChunk(tab, configLines("AAA"))
	e, _ := memEntry(tab, 0)
	raw := e.snap().Raw

	cs := ConnState{Status: ConnConnected, ConnTab: tab, ConnRaw: raw}
	for i := 0; i < 5; i++ {
		autoNoteLivePing(cs, time.Duration(40+i)*time.Millisecond)
	}

	got := e.snap()
	if got.PingStatus != StatusOK || got.Delay != 44 {
		t.Errorf("row = %s/%d, want the last live measurement", got.PingStatus, got.Delay)
	}
	if n := samplesFor(raw); n != 0 {
		t.Errorf("history samples = %d, want the history untouched by live probes", n)
	}
}

// When AUTO cannot bring TUN up it says what is missing, and the way out has to
// fit the copy: an installed copy told to run as administrator went round the
// service the setup program put there for exactly this.
func TestAutoSaysWhatTUNLacks(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings.Language
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings.Language = prev; settingsMu.Unlock() })

	for _, c := range []struct{ lang, state, want, not string }{
		{"en", "needs_admin", "administrator", "service"},
		{"en", "needs_service", "helper service", "administrator"},
		{"en", "needs_helper", "the helper", "administrator"},
		{"ru", "needs_service", "служба Vair, а её нет", "администратор"},
		{"ru", "needs_admin", "администратор", "служба"},
	} {
		settingsMu.Lock()
		appSettings.Language = c.lang
		settingsMu.Unlock()
		got := notifyAutoNeedsAdmin(c.state)
		if !strings.Contains(got, c.want) || strings.Contains(got, c.not) {
			t.Errorf("%s/%s: %q", c.lang, c.state, got)
		}
	}
	// The test binary is no installation: on Windows the answer is rights.
	if s := autoTUNMissing(); s != "needs_admin" && s != "needs_helper" {
		t.Errorf("autoTUNMissing() = %q in a test binary", s)
	}
}
