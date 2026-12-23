package history

import (
	"database/sql"
	"math"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// resetStats gives each test its own history.
func resetStats(t *testing.T) {
	t.Helper()
	ResetForTest()
}

// The whole point: a steady server must beat a faster one that keeps failing,
// and a steady one must beat an erratic one of the same average speed.
func TestStableRankingPrefersTheServerYouCanUse(t *testing.T) {
	resetStats(t)
	const steady, erratic, flaky = int64(1), int64(2), int64(3)

	for i := 0; i < 10; i++ {
		RecordPing(steady, 100, true) // 100 ms, every time
		// Same average as steady, wild swings.
		if i%2 == 0 {
			RecordPing(erratic, 40, true)
		} else {
			RecordPing(erratic, 160, true)
		}
		// Faster than either — when it answers at all, which is a third of the time.
		if i%3 == 0 {
			RecordPing(flaky, 60, true)
		} else {
			RecordPing(flaky, 0, false)
		}
	}

	sSteady := StableScore(steady, 100)
	sErratic := StableScore(erratic, 40)
	sFlaky := StableScore(flaky, 60)

	if sSteady >= sErratic {
		t.Errorf("a steady 100 ms server must score better than an erratic 40/160 one: %.0f vs %.0f", sSteady, sErratic)
	}
	if sSteady >= sFlaky {
		t.Errorf("a steady server must score better than a faster one that fails two probes in three: %.0f vs %.0f", sSteady, sFlaky)
	}
	// And the raw delay — what ranking used before — would have said the opposite.
	if !(40 < 100 && 60 < 100) {
		t.Fatal("the premise of this test is wrong")
	}
}

// Without enough measurements there is no record to rank on — only the raw
// delay, and a charge for how little is known about it. Uncharged, one lucky
// probe (no spread, because there is nothing to have a spread) beat a server
// whose long record HAD been charged for the spread it really has: the same
// mistake MinSamples exists to stop, arriving through the other ruler.
func TestTooLittleHistoryIsChargedForWhatIsNotKnown(t *testing.T) {
	resetStats(t)
	const h = int64(7)
	one := StableScore(h, 100) // nothing recorded at all
	RecordPing(h, 50, true)
	two := StableScore(h, 100)
	for i := 0; i < MinSamples-1; i++ {
		RecordPing(h, 50, true)
	}
	full := StableScore(h, 100)

	if !(one > two && two > 100) {
		t.Errorf("charges = %.0f (none) then %.0f (one sample), want both above the raw 100 and falling", one, two)
	}
	if one > 200 {
		t.Errorf("an unmeasured 100 ms server scores %.0f — the charge should not bury it", one)
	}
	if full == 100 || full > 100 {
		t.Errorf("with enough samples the score is the history (%.0f), not the charged raw delay", full)
	}
}

// A failure says nothing about how fast the server is when it works. Letting a
// timeout drag the mean would make an unreliable server look slow — a different
// problem with a different answer.
func TestFailuresMoveReliabilityNotTheMean(t *testing.T) {
	resetStats(t)
	const h = int64(11)
	for i := 0; i < 5; i++ {
		RecordPing(h, 100, true)
	}
	before, _ := For(h)
	for i := 0; i < 3; i++ {
		RecordPing(h, 0, false)
	}
	after, _ := For(h)

	if math.Abs(after.PingAvg-before.PingAvg) > 0.001 {
		t.Errorf("mean moved on failures: %.2f → %.2f", before.PingAvg, after.PingAvg)
	}
	if after.OK >= before.OK {
		t.Errorf("reliability did not fall: %.2f → %.2f", before.OK, after.OK)
	}
	if after.Samples != before.Samples+3 {
		t.Errorf("failures must still count as measurements: %d → %d", before.Samples, after.Samples)
	}
}

// The history has to forget, or a server that was bad last week can never win
// again no matter how it behaves now.
func TestHistoryForgets(t *testing.T) {
	resetStats(t)
	const h = int64(13)
	for i := 0; i < 20; i++ {
		RecordPing(h, 0, false) // a long run of failures
	}
	bad, _ := For(h)
	for i := 0; i < 20; i++ {
		RecordPing(h, 90, true) // and then it comes back
	}
	good, _ := For(h)

	if bad.OK > 0.05 {
		t.Errorf("twenty failures should leave reliability near zero, got %.2f", bad.OK)
	}
	if good.OK < 0.9 {
		t.Errorf("twenty successes should restore reliability, got %.2f", good.OK)
	}
}

// Jitter is the spread, and a server with none must report none — otherwise
// every candidate carries a penalty and the ranking is just the mean again.
func TestJitterIsZeroForAConstantServer(t *testing.T) {
	resetStats(t)
	const h = int64(17)
	for i := 0; i < 15; i++ {
		RecordPing(h, 120, true)
	}
	s, _ := For(h)
	if j := s.Jitter(); j > 1 {
		t.Errorf("jitter = %.2f ms for a server that always answers in 120 ms", j)
	}
	if math.Abs(s.PingAvg-120) > 1 {
		t.Errorf("mean = %.2f, want 120", s.PingAvg)
	}
}

// An unknown server is not a bad server: nothing is recorded for hash 0 (a raw
// that could not be parsed) and scoring must not invent history for it — only
// charge it for having none, the same as any other unmeasured candidate.
func TestUnknownServerIsLeftAlone(t *testing.T) {
	resetStats(t)
	RecordPing(0, 50, true)
	if _, ok := For(0); ok {
		t.Error("hash 0 is not a server and must not be recorded")
	}
	if got := StableScore(0, 77); got != 77*(1+ThinCharge(0)) {
		t.Errorf("score = %.0f, want the raw 77 charged for having no history", got)
	}
}

// A server with a perfect record must not be charged for one. The averages are
// seeded by the first measurement; blending them in from zero made a config
// that answered four times out of four look 59% reliable, which cost it a
// two-hundred-millisecond penalty it had done nothing to earn.
func TestAPerfectRecordIsNotPenalised(t *testing.T) {
	resetStats(t)
	const h = int64(23)
	for i := 0; i < 4; i++ {
		RecordPing(h, 100, true)
	}
	s, _ := For(h)
	if s.OK < 0.99 {
		t.Errorf("reliability = %.2f after four successes out of four, want 1", s.OK)
	}
	if got, want := StableScore(h, 100), 100.0; got > want+1 {
		t.Errorf("score = %.1f for a flawless 100 ms server, want ~%.0f", got, want)
	}
}

// The mirror image: a server that has never answered must not look fast.
func TestASilentServerIsNotFast(t *testing.T) {
	resetStats(t)
	const h = int64(29)
	for i := 0; i < 4; i++ {
		RecordPing(h, 0, false)
	}
	s, _ := For(h)
	if s.OK > 0.01 {
		t.Errorf("reliability = %.2f after four failures, want 0", s.OK)
	}
	if got := StableScore(h, 0); got < unreliablePenaltyMs {
		t.Errorf("score = %.0f, want at least the full unreliability penalty %d", got, unreliablePenaltyMs)
	}
}

// A history that could not be written waits for the next time, and is read back
// as it was.
func TestWhatWasNotWrittenIsWrittenNextTime(t *testing.T) {
	resetStats(t)
	defer ResetForTest()
	open := func() *sql.DB {
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(t.TempDir(), "h.db")))
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	RecordPing(7, 80, true)
	RecordSpeed(7, 12.5)
	broken := open() // no table in it
	defer broken.Close()
	if Flush(broken) == nil {
		t.Fatal("a write that failed says nothing")
	}
	db := open()
	defer db.Close()
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	Migrate(db)
	if err := Flush(db); err != nil {
		t.Fatal(err)
	}
	ResetForTest()
	if n := Load(db); n != 1 {
		t.Fatalf("%d servers read back, want 1", n)
	}
	if st, ok := For(7); !ok || st.PingAvg != 80 || st.SpeedAvg != 12.5 {
		t.Errorf("read back %+v", st)
	}
}
