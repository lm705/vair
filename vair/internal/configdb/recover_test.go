package configdb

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

// What can be read from a database is read back: the configurations of every
// tab and the connection log.
func TestADamagedDatabaseIsReadRowByRow(t *testing.T) {
	d, path := testDB(t)
	write(t, d, "mine", rowsOf("vless://u@a:443?type=tcp#A", "vless://u@b:443?type=tcp#B"), true)
	d.AddSession(Session{StartedAt: 1, Seconds: 2, Name: "A", Mode: "proxy", Reason: "disconnected"}, 100)
	d.Close()
	cp := filepath.Join(t.TempDir(), "copy.db")
	copyFile(t, path, cp)
	got := readDamaged(cp)
	if got == nil || len(got.configs) < 2 || len(got.sessions) < 1 {
		t.Fatalf("salvaged %+v", got)
	}
}

// A database that fails the corruption probe is kept beside the new one, not
// deleted, and the start says so.
func TestADamagedDatabaseIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "configs.db")
	if err := os.WriteFile(path, []byte(strings.Repeat("A", 8192)), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := Open(path)
	if err != nil {
		t.Fatalf("open after damage: %v", err)
	}
	defer d.Close()
	copies, _ := filepath.Glob(path + ".corrupt-*")
	if len(copies) != 1 {
		t.Errorf("damaged copies kept: %v", copies)
	}
	if d.Recovery == nil || len(copies) != 1 || filepath.Base(d.Recovery.Copy) != filepath.Base(copies[0]) {
		t.Errorf("no recovery noted: %+v", d.Recovery)
	}
}

// A file that is mostly free space is rebuilt smaller.
func TestAMostlyEmptyDatabaseIsCompacted(t *testing.T) {
	d, _ := testDB(t)
	var big []Row
	for i := 0; i < 3000; i++ {
		big = append(big, row(i, fmt.Sprintf("vless://u@host%d:443?type=tcp#%s", i, strings.Repeat("x", 300))))
	}
	write(t, d, "big", big, true)
	if err := d.DeleteTab("big"); err != nil {
		t.Fatal(err)
	}
	pages := func() (n int64) { d.db.QueryRow(`PRAGMA page_count`).Scan(&n); return }
	before := pages()
	prevMin := compactMinFree
	compactMinFree = 1
	defer func() { compactMinFree = prevMin }()
	compactIfMostlyFree(d.db)
	if after := pages(); after*2 > before {
		t.Errorf("pages %d → %d", before, after)
	}
}

// A file whose header is gone — the commonest damage — still gives its rows: a
// copy with the header put back is read.
func TestADamagedHeaderIsRepairedForReading(t *testing.T) {
	d, path := testDB(t)
	write(t, d, "mine", rowsOf("vless://u@a:443?type=tcp#A", "vless://u@b:443?type=tcp#B"), true)
	d.Close()
	cp := filepath.Join(t.TempDir(), "copy.db")
	copyFile(t, path, cp)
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
	got := readDamaged(cp)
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
	d, _ := testDB(t)
	n := (&salvage{configs: []salvagedConfig{
		{tab: "restored", idx: 0, raw: "vless://u@a:443?type=tcp#A", name: "A"},
		{tab: "restored", idx: 1, raw: "vless://u@b:443?type=tcp#B", name: "B"},
	}}).writeTo(d.db)
	got, err := d.Tab("restored")
	if n != 2 || err != nil || len(got) != 2 {
		t.Errorf("restored %d, loaded %d (%v)", n, len(got), err)
	}
}

// Damage in the middle of the file is found when the rows are read, and costs
// the ones on the damaged page: what is before it and after it is kept.
func TestDamageInTheMiddleCostsTheRowsOnThatPage(t *testing.T) {
	d, path := testDB(t)
	const n = 3000
	var rows []Row
	for i := 0; i < n; i++ {
		rows = append(rows, row(i, fmt.Sprintf("vless://u@host%d:443?type=tcp#%s", i, strings.Repeat("x", 200))))
	}
	write(t, d, "mine", rows, true)
	// The leaf that holds a row in the middle, found by its text.
	d.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const page = 4096
	at := strings.Index(string(data), "vless://u@host1500:443") / page * page
	copy(data[at:at+page], strings.Repeat("A", page))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	d, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { d.Close() }()
	if d.Recovery != nil {
		t.Fatal("precondition: the damage is not where opening looks")
	}
	tabs, err := d.Load()
	if err != nil {
		t.Fatal(err)
	}
	got := tabs["mine"]
	if d.Recovery == nil || d.Recovery.Restored != len(got) {
		t.Errorf("recovery: %+v, %d rows", d.Recovery, len(got))
	}
	if lost := n - len(got); lost < 1 || lost > 40 {
		t.Errorf("%d rows lost with one page of %d", lost, page)
	}
	if len(got) == 0 || got[0].Index != 0 || got[len(got)-1].Index != n-1 {
		t.Error("the rows before the page or after it are not all there")
	}
	if copies, _ := filepath.Glob(path + ".corrupt-*"); len(copies) != 1 {
		t.Errorf("damaged copies kept: %v", copies)
	}
	// And the new one is a database like any other.
	write(t, d, "mine", rows[:2], true)
	if n, _ := d.Count("mine"); n != 2 {
		t.Errorf("%d rows after a write", n)
	}
}
