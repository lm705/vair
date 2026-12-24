package dpirun

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// fakeTS is a machine's timestamp switch for the guard to work on.
type fakeTS struct {
	on      bool
	sets    []bool
	failSet error
	failGet error
}

func newFakeGuard(t *testing.T, f *fakeTS) *TCPTimestamps {
	t.Helper()
	return &TCPTimestamps{
		marker: filepath.Join(t.TempDir(), TCPTSMarker),
		get: func() (bool, error) {
			return f.on, f.failGet
		},
		set: func(on bool) error {
			if f.failSet != nil {
				return f.failSet
			}
			f.sets = append(f.sets, on)
			f.on = on
			return nil
		},
	}
}

func markerThere(g *TCPTimestamps) bool {
	_, err := os.Stat(g.marker)
	return err == nil
}

// Off at the start: turned on for a preset that needs them, kept on across a
// restart on another such preset, and turned off for one that does not.
func TestTCPTimestampsOnAndBack(t *testing.T) {
	f := &fakeTS{}
	g := newFakeGuard(t, f)
	if err := g.Need(true); err != nil {
		t.Fatal(err)
	}
	if !f.on || !g.Active() || !markerThere(g) {
		t.Fatalf("after need(true): on=%v active=%v marker=%v", f.on, g.Active(), markerThere(g))
	}
	if err := g.Need(true); err != nil || len(f.sets) != 1 {
		t.Errorf("a second need(true) changed the setting again: %v, %v", f.sets, err)
	}
	if err := g.Need(false); err != nil {
		t.Fatal(err)
	}
	if f.on || g.Active() || markerThere(g) {
		t.Errorf("after need(false): on=%v active=%v marker=%v", f.on, g.Active(), markerThere(g))
	}
	g.Restore() // nothing owed: no change
	if len(f.sets) != 2 {
		t.Errorf("sets = %v, want [true false]", f.sets)
	}
}

// A machine that had them on is left alone, before and after.
func TestTCPTimestampsAlreadyOn(t *testing.T) {
	f := &fakeTS{on: true}
	g := newFakeGuard(t, f)
	if err := g.Need(true); err != nil {
		t.Fatal(err)
	}
	g.Restore()
	if len(f.sets) != 0 || !f.on || markerThere(g) || g.Active() {
		t.Errorf("an on setting was touched: sets=%v on=%v", f.sets, f.on)
	}
}

// A preset that needs them is refused when they cannot be turned on — or read —
// and nothing is left behind.
func TestTCPTimestampsCannotTurnOn(t *testing.T) {
	f := &fakeTS{failSet: errors.New("denied")}
	g := newFakeGuard(t, f)
	if err := g.Need(true); err == nil {
		t.Fatal("need(true) succeeded with a failing switch")
	}
	if markerThere(g) || g.Active() {
		t.Error("a failed turn-on left a marker or a debt")
	}
	f2 := &fakeTS{failGet: errors.New("no key")}
	g2 := newFakeGuard(t, f2)
	if err := g2.Need(true); err == nil || len(f2.sets) != 0 {
		t.Errorf("an unreadable setting was changed blind: %v, %v", f2.sets, err)
	}
}

// A helper that died with them on puts them back at its next start; one that
// could not turn them off keeps the marker for that.
func TestTCPTimestampsRecover(t *testing.T) {
	f := &fakeTS{}
	g := newFakeGuard(t, f)
	if err := g.Need(true); err != nil {
		t.Fatal(err)
	}
	f.failSet = errors.New("busy")
	g.Restore()
	if !markerThere(g) {
		t.Fatal("a failed turn-off dropped the marker")
	}
	// The next run of the helper: a fresh guard over the same marker.
	next := &TCPTimestamps{marker: g.marker, get: g.get, set: g.set}
	f.failSet = nil
	next.Recover()
	if f.on || markerThere(next) {
		t.Errorf("recover left on=%v marker=%v", f.on, markerThere(next))
	}
	// Nothing to recover: nothing is touched.
	before := len(f.sets)
	next.Recover()
	if len(f.sets) != before {
		t.Error("recover with no marker changed the setting")
	}
}

func TestTCPTimestampsNilGuard(t *testing.T) {
	var g *TCPTimestamps
	if err := g.Need(true); err != nil {
		t.Error(err)
	}
	g.Restore()
	g.Recover()
	if g.Active() {
		t.Error("a nil guard is active")
	}
}
