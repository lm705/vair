package core

import (
	"testing"
	"time"
	"vair/internal/history"
	"vair/internal/link"
)

// The dialog must answer from what is already recorded, and say plainly when
// nothing has been. Every figure it shows is one the ranking uses, so a wrong
// one here would describe a decision the program did not make.
func TestConfigHistoryReportsWhatWasMeasured(t *testing.T) {
	const tab = "hist-api-test"
	withScratchTab(t, tab)
	history.ResetForTest()
	PasteChunk(tab, configLines("AAA"))
	state.mu.Lock()
	state.activeTab = tab
	state.mu.Unlock()

	e, _ := memEntry(tab, 0)
	raw := e.snap().Raw

	// Nothing measured yet: the dialog says so rather than showing zeros.
	h := ConfigHistory(0)
	if h == nil {
		t.Fatal("no history for a row that exists")
	}
	if h.Has {
		t.Error("a config nobody has tested reports a history")
	}
	if h.MinSamples != history.MinSamples || h.KeptDays != 30 || h.SpeedHours != 6 {
		t.Errorf("the constants the dialog explains itself with are wrong: %+v", h)
	}

	hash := link.DedupHash(raw)
	history.RecordPing(hash, 100, true)
	history.RecordPing(hash, 120, true)
	history.RecordPing(hash, 0, false)
	history.RecordSpeed(hash, 12.5)

	h = ConfigHistory(0)
	if !h.Has || h.Samples != 3 {
		t.Fatalf("history = %+v, want the three checks", h)
	}
	if !h.Trusted || h.Percent < 0 || h.Percent > 100 {
		t.Errorf("answered = %d%% (trusted=%v), want a share from three checks", h.Percent, h.Trusted)
	}
	if len(h.Recent) != 3 || h.Recent[2] != -1 {
		t.Errorf("recent = %v, want the three checks with the failure last", h.Recent)
	}
	if h.Avg <= 0 || h.LastCheckAgeSec < 0 {
		t.Errorf("delay = %d ms, last check %d s ago", h.Avg, h.LastCheckAgeSec)
	}
	if h.SpeedSeen != 1 || h.SpeedMBps < 12 || h.SpeedAgeSec < 0 {
		t.Errorf("speed = %+v, want the one measurement", h)
	}
	// One measurement is not enough to rank on, and saying so is the point: the
	// dialog shows the figure and marks it untrusted rather than hiding it.
	if h.SpeedTrusted {
		t.Error("one speed measurement should not count as history to rank on")
	}

	// A row that is gone answers with nothing rather than with someone else's
	// history.
	if got := ConfigHistory(99); got != nil {
		t.Errorf("history for a missing row = %+v, want nil", got)
	}
}

// The AUTO panel opens the same dialog for a candidate that belongs to another
// tab, so it asks by the configuration and not by a row of the tab on screen.
// The two addresses must reach the same record — and asking for a configuration
// no tab holds any more must answer nothing rather than the wrong server's
// history.
func TestHistoryCanBeAddressedByTheConfigurationItself(t *testing.T) {
	const shown, other = "hist-raw-shown", "hist-raw-other"
	withScratchTab(t, shown)
	withScratchTab(t, other)
	history.ResetForTest()
	// Two different servers: configLines numbers the address by position, so the
	// second tab is given two entries and the one used is its second — a config
	// with the same body would share the record, the history being the server's
	// and not the row's.
	PasteChunk(shown, configLines("AAA"))
	PasteChunk(other, configLines("AAA", "BBB"))
	state.mu.Lock()
	state.activeTab = shown
	state.mu.Unlock()

	here, _ := memEntry(shown, 0)
	there, _ := memEntry(other, 1)
	rawHere, rawThere := here.snap().Raw, there.snap().Raw
	history.RecordPing(link.DedupHash(rawHere), 100, true)
	history.RecordPing(link.DedupHash(rawThere), 250, true)
	history.RecordPing(link.DedupHash(rawThere), 260, true)

	// The row on screen, both ways round.
	byIdx := ConfigHistory(0)
	byRaw := ConfigHistoryRaw(rawHere)
	if byIdx == nil || byRaw == nil {
		t.Fatalf("history by index = %v, by configuration = %v", byIdx, byRaw)
	}
	if byIdx.Avg != byRaw.Avg || byIdx.Samples != byRaw.Samples || byIdx.Host != byRaw.Host {
		t.Errorf("the two addresses disagree: %+v vs %+v", byIdx, byRaw)
	}

	// A candidate of another tab, which has no row here at all.
	off := ConfigHistoryRaw(rawThere)
	if off == nil || off.Samples != 2 || off.Avg < 240 {
		t.Fatalf("history of a config in another tab = %+v, want its own two checks", off)
	}

	if got := ConfigHistoryRaw("vless://nobody@example.org:443"); got != nil {
		t.Errorf("history of a config no tab holds = %+v, want nil", got)
	}
	if got := ConfigHistoryRaw(""); got != nil {
		t.Errorf("history of an empty configuration = %+v, want nil", got)
	}
}

// A sample's time is stored to the minute, so the age has to be read from the
// middle of that minute. Read from its start, a check taken seconds ago comes
// back as a minute old — and the dialog then says "1 min ago" on one line and
// "just now" on the next, about the same check.
func TestAnAgeIsMeasuredFromTheMiddleOfTheRecordedMinute(t *testing.T) {
	now := time.Now()
	// Recorded 10 seconds ago, in the minute that is still running.
	at := []int32{int32(now.Add(-10*time.Second).Unix() / 60)}
	got := agesOf(at, 1)
	if got[0] < 0 || got[0] >= 60 {
		t.Errorf("age = %d s, want under a minute so it reads as just now", got[0])
	}
	// Recorded an hour ago: still an hour, give or take the half minute.
	at = []int32{int32(now.Add(-time.Hour).Unix() / 60)}
	if got = agesOf(at, 1); got[0] < 3570 || got[0] > 3630 {
		t.Errorf("age = %d s, want an hour within half a minute", got[0])
	}
	// No stamp at all — a row written before times were kept.
	if got = agesOf([]int32{0}, 1); got[0] != -1 {
		t.Errorf("age = %d, want -1 so the dialog says nothing", got[0])
	}
}
