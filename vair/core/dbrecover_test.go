package core

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
}

func rowsOf(raws ...string) []*ConfigEntry {
	var out []*ConfigEntry
	for i, r := range raws {
		out = append(out, mkEntry(i, r, -1, StatusPending, 0, StatusPending))
	}
	return out
}

// What can be read from a database is read back: the configurations of every
// tab and the connection log.
func TestADamagedDatabaseIsReadRowByRow(t *testing.T) {
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.rewriteTabAtomic("mine", rowsOf("vless://u@a:443?type=tcp#A", "vless://u@b:443?type=tcp#B")); err != nil {
		t.Fatal(err)
	}
	s.appendSession(SessionRow{StartedAt: 1, Seconds: 2, Name: "A", Mode: "proxy", Reason: "disconnected"})
	s.db.Close()
	cp := filepath.Join(t.TempDir(), "copy.db")
	copyFile(t, configDBPath(), cp)
	got := salvageDB(cp)
	if got == nil || len(got.configs) < 2 || len(got.sessions) < 1 {
		t.Fatalf("salvaged %+v", got)
	}
}

// A database that fails the corruption probe is kept beside the new one, not
// deleted, and the start says so.
func TestADamagedDatabaseIsKept(t *testing.T) {
	path := configDBPath()
	// The shared test database is put back afterwards.
	saved := filepath.Join(t.TempDir(), "saved.db")
	if _, err := os.Stat(path); err == nil {
		copyFile(t, path, saved)
	}
	t.Cleanup(func() {
		if old, _ := filepath.Glob(path + ".corrupt-*"); old != nil {
			for _, f := range old {
				os.Remove(f)
			}
		}
		if _, err := os.Stat(saved); err == nil {
			copyFile(t, saved, path)
		}
		dbRecovery = nil
	})
	if err := os.WriteFile(path, []byte(strings.Repeat("A", 8192)), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := openConfigStore()
	if err != nil {
		t.Fatalf("open after damage: %v", err)
	}
	s.db.Close()
	copies, _ := filepath.Glob(path + ".corrupt-*")
	if len(copies) != 1 {
		t.Errorf("damaged copies kept: %v", copies)
	}
	if dbRecovery == nil || dbRecovery.copy == "" {
		t.Errorf("no recovery noted: %+v", dbRecovery)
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
		s.db.Close()
		state.mu.Lock()
		state.tabs = prevTabs
		state.mu.Unlock()
		markTabDeleting("gone", false)
	})
	if err := s.rewriteTabAtomic("gone", rowsOf("vless://u@c:443?type=tcp#C")); err != nil {
		t.Fatal(err)
	}
	markTabDeleting("gone", true)
	recoverOrphanTabs()
	if TabDetail("gone").ID != "" {
		t.Error("the deleted tab came back")
	}
	if n, _ := s.tabCount("gone"); n != 0 {
		t.Errorf("%d rows left", n)
	}
	if len(tabsBeingDeleted()) != 0 {
		t.Error("still marked as being deleted")
	}
}

// A file that is mostly free space is rebuilt smaller.
func TestAMostlyEmptyDatabaseIsCompacted(t *testing.T) {
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()
	var big []*ConfigEntry
	for i := 0; i < 3000; i++ {
		big = append(big, mkEntry(i, fmt.Sprintf("vless://u@host%d:443?type=tcp#%s", i, strings.Repeat("x", 300)), -1, StatusPending, 0, StatusPending))
	}
	if err := s.rewriteTabAtomic("big", big); err != nil {
		t.Fatal(err)
	}
	if err := s.deleteTabRows("big"); err != nil {
		t.Fatal(err)
	}
	pages := func() (n int64) { s.db.QueryRow(`PRAGMA page_count`).Scan(&n); return }
	before := pages()
	prevMin := compactMinFree
	compactMinFree = 1
	defer func() { compactMinFree = prevMin }()
	compactIfMostlyFree(s.db)
	if after := pages(); after*2 > before {
		t.Errorf("pages %d → %d", before, after)
	}
}

// A file whose header is gone — the commonest damage — still gives its rows: a
// copy with the header put back is read.
func TestADamagedHeaderIsRepairedForReading(t *testing.T) {
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.rewriteTabAtomic("mine", rowsOf("vless://u@a:443?type=tcp#A", "vless://u@b:443?type=tcp#B")); err != nil {
		t.Fatal(err)
	}
	s.db.Close()
	cp := filepath.Join(t.TempDir(), "copy.db")
	copyFile(t, configDBPath(), cp)
	data, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		data[i] = 'A'
	}
	if err := os.WriteFile(cp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got := salvageDB(cp)
	mine := 0
	if got != nil {
		for _, c := range got.configs {
			if c.tab == "mine" {
				mine++
			}
		}
	}
	if mine != 2 {
		t.Errorf("rows of the tab read back: %d, want 2", mine)
	}
	if _, err := os.Stat(cp + ".repair"); err == nil {
		t.Error("the repaired copy was left behind")
	}
}

// What is recovered loads: the rows written back are read by the same loader a
// start uses.
func TestRecoveredRowsLoad(t *testing.T) {
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()
	s.deleteTabRows("restored") //nolint:errcheck
	n := restoreSalvage(s.db, &dbSalvage{configs: []salvagedConfig{
		{tab: "restored", idx: 0, raw: "vless://u@a:443?type=tcp#A", name: "A"},
		{tab: "restored", idx: 1, raw: "vless://u@b:443?type=tcp#B", name: "B"},
	}})
	got, err := s.allEntriesOrdered("restored")
	if n != 2 || err != nil || len(got) != 2 {
		t.Errorf("restored %d, loaded %d (%v)", n, len(got), err)
	}
}
