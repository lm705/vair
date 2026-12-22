package core

import (
	"sort"
	"testing"
	"time"
)

// The comparator autoCandidates sorts with, exercised directly: building a
// candidate list needs tabs, entries and a store, and none of that is what
// these two questions are about.
func sortCands(out []autoCand, rankBySpeed, rankStable bool) []autoCand {
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].rank != out[j].rank {
			return out[i].rank < out[j].rank
		}
		if out[i].rank == 0 {
			if rankBySpeed {
				si, sj := out[i].speed, out[j].speed
				if (si > 0) != (sj > 0) {
					return si > 0
				}
				if si > 0 && sj > 0 && si != sj {
					return si > sj
				}
			}
			return out[i].score < out[j].score
		}
		if rankStable && out[i].stable && out[j].stable {
			return out[i].score < out[j].score
		}
		if rankStable && out[i].stable != out[j].stable {
			return out[i].stable
		}
		return false
	})
	return out
}

// With both switches on, speed decides and history is only the tie-break. That
// is worth pinning down: the two read as independent choices and are not.
func TestSpeedRankingOverridesHistory(t *testing.T) {
	cands := []autoCand{
		{raw: "steady", rank: 0, speed: 5, score: 50, stable: true},
		{raw: "fast-but-flaky", rank: 0, speed: 40, score: 400, stable: true},
	}
	got := sortCands(cands, true, true)
	if got[0].raw != "fast-but-flaky" {
		t.Errorf("with speed ranking on, the fastest should win; got %q", got[0].raw)
	}
	// History alone picks the other one.
	got = sortCands([]autoCand{
		{raw: "steady", rank: 0, speed: 5, score: 50, stable: true},
		{raw: "fast-but-flaky", rank: 0, speed: 40, score: 400, stable: true},
	}, false, true)
	if got[0].raw != "steady" {
		t.Errorf("history ranking should prefer the steady one; got %q", got[0].raw)
	}
}

// The first connection after a restart: nothing has been pinged this session,
// so every candidate is rank 1. History used to be ignored entirely there —
// the one moment there is nothing else to go on.
func TestHistoryOrdersCandidatesWithNoFreshPing(t *testing.T) {
	cands := []autoCand{
		{raw: "unknown", rank: 1},
		{raw: "slow-history", rank: 1, score: 900, stable: true},
		{raw: "good-history", rank: 1, score: 90, stable: true},
	}
	got := sortCands(cands, false, true)
	if got[0].raw != "good-history" {
		t.Errorf("first pick = %q, want the server with the best history", got[0].raw)
	}
	if got[2].raw != "unknown" {
		t.Errorf("a server nobody has measured should come last, got order %q %q %q",
			got[0].raw, got[1].raw, got[2].raw)
	}
	// With the setting off, the order is left exactly as it was.
	same := sortCands([]autoCand{
		{raw: "unknown", rank: 1},
		{raw: "slow-history", rank: 1, score: 900, stable: true},
		{raw: "good-history", rank: 1, score: 90, stable: true},
	}, false, false)
	if same[0].raw != "unknown" {
		t.Errorf("with history ranking off the order must not change; got %q first", same[0].raw)
	}
}

// The speed history ranks on what a server can be RELIED ON to give: the same
// average delivered steadily beats the same average delivered in bursts.
func TestSpeedHistoryPrefersTheSteadyServer(t *testing.T) {
	steady := nodeStat{SpeedAvg: 50, SpeedVar: 1, SpeedSeen: 5, SpeedAt: time.Now()}
	bursty := nodeStat{SpeedAvg: 50, SpeedVar: 400, SpeedSeen: 5, SpeedAt: time.Now()}
	if !steady.SpeedTrusted() || !bursty.SpeedTrusted() {
		t.Fatal("both should have enough recent history")
	}
	if steady.SpeedScore() <= bursty.SpeedScore() {
		t.Errorf("steady %.1f should beat bursty %.1f", steady.SpeedScore(), bursty.SpeedScore())
	}
	// And a faster-but-erratic server still wins if it is far enough ahead.
	fast := nodeStat{SpeedAvg: 90, SpeedVar: 400, SpeedSeen: 5, SpeedAt: time.Now()}
	if fast.SpeedScore() <= steady.SpeedScore() {
		t.Errorf("90 Mbps ±20 (%.1f) should still beat 50 Mbps ±1 (%.1f)", fast.SpeedScore(), steady.SpeedScore())
	}
}

// Speed ages badly, so old history is not history any more.
func TestSpeedHistoryExpires(t *testing.T) {
	old := nodeStat{SpeedAvg: 50, SpeedVar: 1, SpeedSeen: 9, SpeedAt: time.Now().Add(-24 * time.Hour)}
	if old.SpeedTrusted() {
		t.Error("a day-old speed measurement should not be ranked on")
	}
	few := nodeStat{SpeedAvg: 50, SpeedSeen: 2, SpeedAt: time.Now()}
	if few.SpeedTrusted() {
		t.Error("two measurements are not a history")
	}
}

// A failed speed test is usually the test endpoint refusing, not the server
// being slow, so it must not touch the history at all.
func TestFailedSpeedTestsDoNotCount(t *testing.T) {
	const h = int64(987654321)
	nodeStats.Lock()
	delete(nodeStats.m, h)
	nodeStats.Unlock()

	recordSpeedStat(h, 40)
	recordSpeedStat(h, 0) // a failure arrives as no throughput
	recordSpeedStat(h, 44)
	st, ok := statsFor(h)
	if !ok {
		t.Fatal("nothing recorded")
	}
	if st.SpeedSeen != 2 {
		t.Errorf("SpeedSeen = %d, want 2 — the failure should not have counted", st.SpeedSeen)
	}
	if st.SpeedAvg < 40 {
		t.Errorf("the failure dragged the average down to %.1f", st.SpeedAvg)
	}
}

// The two old switches become one mode, and the case that matters is both on:
// the program ranked by speed then, so migrating to anything else would change
// which server AUTO picks for everyone who had both — the exact surprise an
// update must not deliver.
func TestRankModeMigratesFromTheOldSwitches(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() }()

	for _, tc := range []struct {
		mode          string
		bySpeed, stab bool
		want          string
	}{
		{"", false, false, rankByDelay},
		{"", true, false, rankBySpeedLast},
		{"", false, true, rankByPingHistory},
		{"", true, true, rankBySpeedLast}, // what the program actually did
		{rankBySpeedHistory, false, false, rankBySpeedHistory},
		{rankByPingHistory, true, true, rankByPingHistory}, // an explicit mode wins
		{"nonsense", false, true, rankByPingHistory},       // unknown → derive
	} {
		settingsMu.Lock()
		appSettings.AutoRankMode = tc.mode
		appSettings.AutoRankBySpeed, appSettings.AutoRankStable = tc.bySpeed, tc.stab
		settingsMu.Unlock()
		if got := autoRankMode(); got != tc.want {
			t.Errorf("mode=%q speed=%v stable=%v → %q, want %q", tc.mode, tc.bySpeed, tc.stab, got, tc.want)
		}
	}

	// And the old pair is kept in step when the mode is saved, so a downgrade
	// lands on the nearest equivalent rather than the default.
	for _, tc := range []struct {
		mode          string
		bySpeed, stab bool
	}{
		{rankByDelay, false, false},
		{rankBySpeedLast, true, false},
		{rankByPingHistory, false, true},
		{rankBySpeedHistory, true, false},
	} {
		s := AppSettings{AutoRankMode: tc.mode}
		syncAutoRankLegacy(&s)
		if s.AutoRankBySpeed != tc.bySpeed || s.AutoRankStable != tc.stab {
			t.Errorf("%q → speed=%v stable=%v, want %v/%v",
				tc.mode, s.AutoRankBySpeed, s.AutoRankStable, tc.bySpeed, tc.stab)
		}
	}
}

// A server AUTO has to abandon should not still look like its best candidate.
//
// The health probe left no trace: the row kept the "ok" from its last bulk
// ping, the history never heard about it, and the ranking went on offering the
// dead server first — connect, fail, switch away, come back a minute later, for
// as long as it kept half-working.
func TestGivingUpOnAConfigIsRecorded(t *testing.T) {
	raw := "vless://dead@example.com:443#Germany - 8"
	hash := hashBody(raw)
	nodeStats.Lock()
	delete(nodeStats.m, hash)
	nodeStats.Unlock()
	// Three good checks, so the history is trusted and worth spoiling.
	for i := 0; i < 3; i++ {
		recordPingStat(hash, 50, true)
	}
	before, _ := statsFor(hash)
	if !before.Trusted() || before.OK != 1 {
		t.Fatalf("setup: trusted=%v ok=%v", before.Trusted(), before.OK)
	}

	e := &ConfigEntry{Index: 0, Raw: raw, Name: "Germany - 8", Delay: 50, PingStatus: StatusOK}
	state.mu.Lock()
	state.tabEntries["t1"] = []*ConfigEntry{e}
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		delete(state.tabEntries, "t1")
		state.mu.Unlock()
	}()

	autoNoteDeadConfig(ConnState{Status: ConnConnected, ConnTab: "t1", ConnRaw: raw, EntryIndex: 0})

	if got := e.snap().PingStatus; got != StatusFailed {
		t.Errorf("row ping status = %q, want failed — it ranks in the top group otherwise", got)
	}
	after, _ := statsFor(hash)
	if after.Samples != before.Samples+1 {
		t.Errorf("samples = %d, want exactly one more than %d", after.Samples, before.Samples)
	}
	if after.OK >= before.OK {
		t.Errorf("success rate %v did not fall from %v", after.OK, before.OK)
	}
}
