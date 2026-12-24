package core

import (
	"os"
	"testing"
	"time"

	"vair/internal/configdb"
	"vair/internal/osutil"
)

func mkEntry(idx int, raw string, ping int64, ps Status, speed float64, ss Status) *ConfigEntry {
	return entryOf(EntryData{
		Index: idx, Raw: raw, Name: raw, Host: "h", Port: 443,
		Network: "tcp", Security: "reality", Protocol: "vless",
		Delay: ping, PingStatus: ps, SpeedMBps: speed, SpeedStatus: ss,
	})
}

func rowsOf(raws ...string) []*ConfigEntry {
	var out []*ConfigEntry
	for i, r := range raws {
		out = append(out, mkEntry(i, r, -1, StatusPending, 0, StatusPending))
	}
	return out
}

// A row comes back from the database as it was written, and a result waiting for
// its batch reaches the row it is of.
func TestConfigStore(t *testing.T) {
	s, err := openConfigStore() // under the test root (TestMain)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const tab = "t1"
	entries := []*ConfigEntry{
		mkEntry(0, "vless://u@h:443?type=tcp#zero", -1, StatusPending, 0, StatusPending),
		mkEntry(1, "vless://u@h:443?type=tcp#one", 100, StatusOK, 0, StatusPending),
		mkEntry(2, "vless://u@h:443?type=tcp#two", 50, StatusOK, 20, StatusOK),
		mkEntry(3, "vless://u@h:443?type=tcp#three", -1, StatusFailed, 0, StatusFailed),
	}
	entries[3].PingErr, entries[3].SpeedErr, entries[3].Src = "timeout", "refused", 9
	if err := s.writeEntries(tab, entries); err != nil {
		t.Fatal(err)
	}
	got, err := s.loadTab(tab)
	if err != nil || len(got) != len(entries) {
		t.Fatalf("%d rows (%v)", len(got), err)
	}
	for i := range got {
		if got[i].EntryData != entries[i].EntryData {
			t.Errorf("row %d: %+v, was %+v", i, got[i].EntryData, entries[i].EntryData)
		}
	}

	defer memSetup(tab, entries)()
	entries[0].Delay, entries[0].PingStatus = 30, StatusOK
	entries[1].SpeedMBps, entries[1].SpeedStatus = 99.5, StatusTestingSpeed // cut off
	s.queueResult(tab, entries[0])
	s.queueResult(tab, entries[1])
	s.flushResults()
	after, _ := s.loadTab(tab)
	if after[0].Delay != 30 || after[0].PingStatus != StatusOK {
		t.Errorf("row 0: ping %v, %v", after[0].Delay, after[0].PingStatus)
	}
	if after[1].SpeedMBps != 99.5 || after[1].SpeedStatus != StatusPending {
		t.Errorf("row 1: speed %v, %v", after[1].SpeedMBps, after[1].SpeedStatus)
	}
}

// A tab deleted while its rows were still being removed does not come back as
// "Recovered N" on the next start: its rows are removed.
func TestATabBeingDeletedIsNotRecovered(t *testing.T) {
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	prev := store
	store = s
	state.mu.Lock()
	prevTabs := state.tabs
	state.tabs = []Tab{{ID: "main", IsMain: true}}
	state.mu.Unlock()
	t.Cleanup(func() {
		store = prev
		s.Close()
		state.mu.Lock()
		state.tabs = prevTabs
		state.mu.Unlock()
		markTabDeleting("gone", false)
	})
	if err := s.writeEntries("gone", rowsOf("vless://u@c:443?type=tcp#C")); err != nil {
		t.Fatal(err)
	}
	markTabDeleting("gone", true)
	recoverOrphanTabs()
	if TabDetail("gone").ID != "" {
		t.Error("the deleted tab came back")
	}
	if n, _ := s.Count("gone"); n != 0 {
		t.Errorf("%d rows left", n)
	}
	if len(tabsBeingDeleted()) != 0 {
		t.Error("still marked as being deleted")
	}
}

// Rows removed while the tab was given another order are the ones that go from
// the database, not the ones that have their numbers now.
func TestRowsRemovedWhileTheTabIsReordered(t *testing.T) {
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	prev := store
	store = s
	const tab = "tab-race"
	state.mu.Lock()
	prevTabs := state.tabs
	state.tabs = []Tab{{ID: "main", IsMain: true}, {ID: tab, Closable: true}}
	state.mu.Unlock()
	rows := rowsOf("vless://u@a:443?type=tcp#A", "vless://u@b:443?type=tcp#B", "vless://u@c:443?type=tcp#C", "vless://u@d:443?type=tcp#D")
	restore := memSetup(tab, rows)
	t.Cleanup(func() {
		restore()
		s.DeleteTab(tab) //nolint:errcheck
		store = prev
		s.Close()
		state.mu.Lock()
		state.tabs = prevTabs
		state.mu.Unlock()
	})
	dbPersist(tab)

	// A write under way holds the turn; behind it, A goes, and the rest is
	// turned round before the database is asked to delete it.
	busy, free := make(chan struct{}), make(chan struct{})
	go s.WriteResults(func() map[string][]configdb.Row { close(busy); <-free; return nil }) //nolint:errcheck
	<-busy
	done := make(chan struct{})
	go func() { removeRows(tab, map[*ConfigEntry]bool{rows[0]: true}); close(done) }()
	for tabRows(tab) != 3 {
		time.Sleep(time.Millisecond)
	}
	turned := []*ConfigEntry{rows[3], rows[2], rows[1]}
	state.mu.Lock()
	number(turned)
	state.tabEntries[tab] = turned
	state.mu.Unlock()
	close(free)
	<-done

	got, err := s.loadTab(tab)
	var names string
	for _, e := range got {
		names += e.Raw[len(e.Raw)-1:]
	}
	if err != nil || names != "DCB" {
		t.Errorf("in the database: %q (%v), want DCB", names, err)
	}
}

// Results that could not be written wait for the next batch.
func TestResultsThatCouldNotBeSavedAreSavedLater(t *testing.T) {
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	const tab = "tab-later"
	rows := rowsOf("vless://u@a:443?type=tcp#A", "vless://u@b:443?type=tcp#B")
	defer memSetup(tab, rows)()
	if err := s.writeEntries(tab, rows); err != nil {
		t.Fatal(err)
	}
	rows[1].Delay, rows[1].PingStatus = 42, StatusOK
	s.queueResult(tab, rows[1])
	s.Close() // every write fails
	s.flushResults()

	again, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	defer again.DeleteTab(tab) //nolint:errcheck
	s.DB = again.DB
	s.flushResults()
	got, err := again.loadTab(tab)
	if err != nil || len(got) != 2 || got[1].Delay != 42 {
		t.Errorf("read back %d rows (%v), the result is not among them", len(got), err)
	}
}

// A database that cannot be read is left as it is: no store, so nothing is
// written over it, and the reason is kept for the user.
func TestAnUnreadableDatabaseIsLeftAlone(t *testing.T) {
	path := osutil.DataPath("configs.db")
	kept := path + ".kept"
	if err := os.Rename(path, kept); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	prev := store
	store = nil
	t.Cleanup(func() {
		store, storeFailure = prev, nil
		os.RemoveAll(path)
		os.Rename(kept, path) //nolint:errcheck
	})
	if err := os.Mkdir(path, 0o755); err != nil { // no file to open there
		t.Fatal(err)
	}
	if rows := readConfigStore(); rows != nil || store != nil || storeFailure == nil {
		t.Errorf("rows %v, store %v, reason %v", rows, store, storeFailure)
	}
	if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
		t.Errorf("what was there is gone: %v", err)
	}
}
