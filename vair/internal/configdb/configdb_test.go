package configdb

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"

	"vair/internal/history"
	"vair/internal/link"
)

// A database of the first versions (body TEXT and its index) loses the column and
// has the keys instead: two rows sharing a body get the same one.
func TestMigrateBodyHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE configs (id INTEGER PRIMARY KEY, tab_id TEXT NOT NULL, idx INTEGER NOT NULL,
		raw TEXT NOT NULL, body TEXT NOT NULL, name TEXT, host TEXT, port INTEGER, network TEXT,
		security TEXT, protocol TEXT, ping INTEGER NOT NULL DEFAULT -1, ping_status TEXT NOT NULL DEFAULT 'pending',
		ping_err TEXT, speed REAL NOT NULL DEFAULT 0, speed_status TEXT NOT NULL DEFAULT 'pending',
		speed_err TEXT, speed_live REAL NOT NULL DEFAULT 0)`); err != nil {
		t.Fatalf("create legacy table: %v", err)
	}
	db.Exec(`CREATE INDEX idx_configs_tab_body ON configs(tab_id, body)`)
	if !columnExists(db, "configs", "body") {
		t.Fatal("precondition: legacy table should have a body column")
	}
	ins := func(idx int, raw string) {
		db.Exec(`INSERT INTO configs (tab_id,idx,raw,body,name,host,port,network,security,protocol)
			VALUES ('t',?,?,?,?,?,?,?,?,?)`, idx, raw, link.NodeBody(raw), "n", "h", 443, "tcp", "reality", "vless")
	}
	ins(0, "vless://u@h:443?type=tcp#a")
	ins(1, "vless://u@h:443?type=tcp#b") // same body as 0
	ins(2, "vless://u@h:8443?type=tcp#c")

	if _, err := db.Exec(history.Schema); err != nil {
		t.Fatal(err)
	}
	migrateBodyHash(db)
	migrateDedupKeys(db)

	if columnExists(db, "configs", "body") {
		t.Error("legacy body column should be dropped")
	}
	if !columnExists(db, "configs", "body_hash") {
		t.Fatal("body_hash column missing after migration")
	}
	var zeros int
	db.QueryRow(`SELECT COUNT(*) FROM configs WHERE body_hash=0`).Scan(&zeros)
	if zeros != 0 {
		t.Errorf("%d rows left with body_hash=0", zeros)
	}
	var distinct int
	db.QueryRow(`SELECT COUNT(DISTINCT body_hash) FROM configs`).Scan(&distinct)
	if distinct != 2 {
		t.Errorf("distinct body_hash=%d want 2 (rows 0,1 share a body)", distinct)
	}
	db.Close()
}

func testDB(t *testing.T) (*DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "configs.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, path
}

func row(idx int, raw string) Row {
	return Row{Index: idx, Raw: raw, Name: raw, Host: "h", Port: 443, Network: "tcp", Security: "reality",
		Protocol: "vless", Ping: -1, PingStatus: "pending", SpeedStatus: "pending"}
}

func rowsOf(raws ...string) []Row {
	var out []Row
	for i, r := range raws {
		out = append(out, row(i, r))
	}
	return out
}

func write(t *testing.T, d *DB, tab string, rows []Row, atomic bool) {
	t.Helper()
	err := d.WriteTab(tab, func() (Rows, bool) {
		return Rows{Len: len(rows), At: func(i int) Row { return rows[i] }}, true
	}, atomic, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func indices(t *testing.T, d *DB, tab string) []int {
	t.Helper()
	rows, err := d.Tab(tab)
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, r := range rows {
		out = append(out, r.Index)
	}
	return out
}

// What is written of a tab is read back as it was, in its order; what changes a
// row changes that one, and what removes some leaves the others their places.
func TestTheRowsOfATab(t *testing.T) {
	d, _ := testDB(t)
	rows := rowsOf("vless://u@h:443?type=tcp#zero", "vless://u@h:443?type=tcp#one", "vless://u@h:443?type=tcp#two", "vless://u@h:443?type=tcp#three")
	rows[2].Ping, rows[2].PingStatus, rows[2].Speed, rows[2].SpeedStatus = 50, "ok", 20, "ok"
	rows[3].PingStatus, rows[3].PingErr, rows[3].Src = "failed", "timeout", -7
	for _, atomic := range []bool{false, true} {
		write(t, d, "t", rows, atomic)
		if got, err := d.Tab("t"); err != nil || !reflect.DeepEqual(got, rows) {
			t.Fatalf("atomic %v: read back %+v (%v)", atomic, got, err)
		}
	}
	write(t, d, "other", rows[:1], true)

	one := rows[1]
	one.Speed, one.SpeedStatus = 99.5, "ok"
	if err := d.WriteResults(func() map[string][]Row { return map[string][]Row{"t": {one}} }); err != nil {
		t.Fatal(err)
	}
	if err := d.Rename("t", 0, rows[0].Raw, "new", "vless://u@h:443?type=tcp#new"); err != nil {
		t.Fatal(err)
	}
	// The row has another link by now: it was meant for the one that was there.
	if err := d.Rename("t", 2, rows[0].Raw, "wrong", "vless://u@h:443?type=tcp#wrong"); err != nil {
		t.Fatal(err)
	}
	got, _ := d.Tab("t")
	if got[1] != one || got[0].Name != "new" || got[0].Raw != "vless://u@h:443?type=tcp#new" || got[2] != rows[2] {
		t.Errorf("after a result and a rename: %+v", got)
	}

	if err := d.DeleteRows("t", func() []int { return []int{1, 2} }); err != nil {
		t.Fatal(err)
	}
	if got := indices(t, d, "t"); !reflect.DeepEqual(got, []int{0, 3}) {
		t.Errorf("after two went: %v", got)
	}
	if err := d.ResetResults("t"); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.Tab("t"); got[1].PingStatus != "pending" || got[1].PingErr != "" || got[1].Src != -7 {
		t.Errorf("after a reset: %+v", got[1])
	}
	if ids, _ := d.TabIDs(); len(ids) != 2 {
		t.Errorf("tabs: %v", ids)
	}
	if err := d.DeleteTab("t"); err != nil {
		t.Fatal(err)
	}
	if n, _ := d.Count("t"); n != 0 {
		t.Errorf("%d rows left of a deleted tab", n)
	}
	if n, _ := d.Count("other"); n != 1 {
		t.Errorf("another tab has %d rows", n)
	}
}

// A tab that is gone by the time its write has its turn is not written.
func TestATabThatIsGoneIsNotWritten(t *testing.T) {
	d, _ := testDB(t)
	rows := rowsOf("vless://u@h:443?type=tcp#a")
	if err := d.WriteTab("t", func() (Rows, bool) {
		return Rows{Len: 1, At: func(int) Row { return rows[0] }}, false
	}, true, nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := d.Count("t"); n != 0 {
		t.Errorf("%d rows", n)
	}
}

// A new version of the identity gives some servers another hash; what was
// measured about them goes along, and stays with the ones that keep theirs.
func TestDedupMigrationKeepsTheHistory(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(t.TempDir(), "old.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	const (
		plain = "hysteria2://pw@example.com:443#a"
		hops  = "hysteria2://pw@example.com:443?mport=20000-30000#b"
	)
	old := link.DedupHash(plain) // what both had while the hopping was not looked at
	for i, raw := range []string{plain, hops} {
		if _, err := db.Exec(`INSERT INTO configs (tab_id, idx, raw, body_hash) VALUES ('t', ?, ?, ?)`, i, raw, old); err != nil {
			t.Fatal(err)
		}
	}
	db.Exec(`INSERT INTO node_stats (body_hash, ping_avg, samples) VALUES (?, 42, 7)`, old)
	db.Exec(`PRAGMA user_version = 3`)

	migrateDedupKeys(db)

	for _, raw := range []string{plain, hops} {
		var avg float64
		if err := db.QueryRow(`SELECT s.ping_avg FROM configs c JOIN node_stats s ON s.body_hash = c.body_hash WHERE c.raw = ?`, raw).Scan(&avg); err != nil || avg != 42 {
			t.Errorf("%s: history %v (%v)", raw, avg, err)
		}
	}
	var hash int64
	db.QueryRow(`SELECT body_hash FROM configs WHERE raw = ?`, hops).Scan(&hash)
	if hash == old || hash != link.DedupHash(hops) {
		t.Errorf("the hash was not recomputed: %d", hash)
	}
}

// Keys that could not all be written are not taken for written: the next start
// makes the pass again.
func TestAMigrationThatFailedIsRepeated(t *testing.T) {
	d, _ := testDB(t)
	write(t, d, "t", rowsOf("vless://u@a:443?type=tcp#A", "vless://u@b:443?type=tcp#B"), true)
	run := func(q string) {
		t.Helper()
		if _, err := d.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	run(`UPDATE configs SET body_hash = 5`)
	run(`PRAGMA user_version = 3`)
	run(`CREATE TRIGGER full BEFORE UPDATE ON configs WHEN NEW.idx = 1 BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	left := func() (ver, old int) {
		d.db.QueryRow(`PRAGMA user_version`).Scan(&ver)                              //nolint:errcheck
		d.db.QueryRow(`SELECT COUNT(*) FROM configs WHERE body_hash = 5`).Scan(&old) //nolint:errcheck
		return
	}
	migrateDedupKeys(d.db)
	if ver, old := left(); ver != 3 || old != 2 {
		t.Errorf("after the failure: version %d, %d old keys", ver, old)
	}
	run(`DROP TRIGGER full`)
	migrateDedupKeys(d.db)
	if ver, old := left(); ver != dedupKeyVersion || old != 0 {
		t.Errorf("after the repeat: version %d, %d old keys", ver, old)
	}
}
