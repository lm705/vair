package crash

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// started is Vair as it starts: after a crash, or not.
func started(t *testing.T, dir, version string, crashed bool) *Blame {
	t.Helper()
	b, err := NewBlame(dir, version, crashed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b
}

func TestTheServerThatStopsVairIsFound(t *testing.T) {
	dir := t.TempDir()
	// A connection that works, and tests at the same time.
	b := started(t, dir, "1", false)
	b.Begin("connected")
	b.Proved("connected")
	b.Test("passed")()
	for _, s := range []string{"good", "bad", "other"} {
		b.Test(s)
	}
	b.Close()

	b = started(t, dir, "1", true)
	for _, s := range []string{"connected", "passed", "good", "bad", "other"} {
		if b.Out(s) {
			t.Errorf("%s is left alone after one crash", s)
		}
	}
	// The suspects are tested again, one at a time.
	b.Begin("connected")
	b.Proved("connected")
	over := b.Test("good")
	second := make(chan struct{})
	go func() { b.Test("bad"); close(second) }()
	select {
	case <-second:
		t.Fatal("two suspects are tested at a time")
	case <-time.After(50 * time.Millisecond):
	}
	b.Test("fresh")
	over()
	<-second
	b.Close()

	b = started(t, dir, "1", true)
	for s, out := range map[string]bool{"connected": false, "good": false, "bad": true, "other": false, "fresh": false} {
		if b.Out(s) != out {
			t.Errorf("%s: left alone %t", s, !out)
		}
	}
	if b.Count() != 1 {
		t.Error(b.Count(), "are left alone")
	}
	b.Close()

	// It stays so after a start without a crash, until the user asks for a test.
	b = started(t, dir, "1", false)
	if !b.Out("bad") {
		t.Error("forgotten")
	}
	b.Retry("bad")
	if b.Out("bad") {
		t.Error("the user's test is refused")
	}
	b.Test("bad")
	b.Close()
	b = started(t, dir, "1", true)
	if !b.Out("bad") {
		t.Error("another crash is not counted")
	}
	b.Retry("bad")
	b.Test("bad")()
	b.Close()
	if b = started(t, dir, "1", false); b.Out("bad") {
		t.Error("it has passed, and is left alone")
	}
}

// A server that crashes Vair only after it has answered is known by being there
// alone, and two crashes of long ago and of now are not of one cause.
func TestAConnectionThatStopsVair(t *testing.T) {
	dir := t.TempDir()
	crash := func() *Blame {
		b := started(t, dir, "1", true)
		if !b.Out("bad") {
			b.Begin("bad")
			b.Proved("bad")
		}
		b.Close()
		return b
	}
	crash() // nothing was running yet
	if crash().Out("bad") {
		t.Error("left alone after one crash")
	}
	if !crash().Out("bad") {
		t.Error("not found")
	}
	if b := started(t, dir, "2", false); b.Out("bad") {
		t.Error("another version has other engines")
	}

	b := &Blame{strikes: map[string]strike{}}
	now := time.Now()
	b.strike("s", now.Add(-2*apart))
	b.strike("s", now)
	if b.strikes["s"].Times != 1 {
		t.Error("crashes that are far apart are counted together")
	}
}

func TestTheJournalDoesNotGrow(t *testing.T) {
	b := started(t, t.TempDir(), "1", false)
	for range 3000 {
		b.Test("a")()
	}
	if i, err := b.journal.Stat(); err != nil || i.Size() > journalKept+100 {
		t.Error(i.Size(), err)
	}
}

// A connection says all the time that its server answers. The journal has it once.
func TestAnAnswerIsNotedOnce(t *testing.T) {
	dir := t.TempDir()
	b := started(t, dir, "1", false)
	for range 2 {
		b.Begin("connected")
		for range 100 {
			b.Proved("connected")
		}
		b.End("connected")
	}
	b.Proved("connected") // a word that came late
	text, err := os.ReadFile(filepath.Join(dir, journal))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(text), "\n"); n != 6 {
		t.Errorf("%d lines:\n%s", n, text)
	}
}
