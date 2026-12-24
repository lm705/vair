package configdb

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vair/internal/link"
)

// A damaged configs.db.
//
// It used to be deleted on the spot, together with every copy kept from an
// earlier crash: a tab of the user's own configurations — which exists nowhere
// else, tabs.json holds only its settings — the measurement history and the
// connection log went with it, and the window said nothing. Now the damaged
// file is kept beside the new one (the newest copy only), whatever can still
// be read from it is carried into the new database, and the user is told what
// happened and where the copy is.

// salvage is what could be read from a damaged database.
type salvage struct {
	configs  []salvagedConfig
	sessions []Session
}

type salvagedConfig struct {
	tab, raw, name, host, network, security, protocol string
	idx, port                                         int
}

// Recovery is what became of a damaged database.
type Recovery struct {
	Copy     string // where the damaged file is kept, "" when it could not be
	Restored int    // configurations carried into the new one
}

// startAnew sets the damaged file aside and starts a new one with what can still
// be read of it.
func (d *DB) startAnew() error {
	kept := quarantine(d.path)
	var saved *salvage
	if kept != "" {
		saved = readDamaged(kept)
	} else {
		// It could not even be renamed: once it is read, removing it is the only
		// way left to a usable program.
		saved = readDamaged(d.path)
		for _, sfx := range []string{"", "-journal", "-wal", "-shm"} {
			os.Remove(d.path + sfx) //nolint:errcheck
		}
	}
	db, err := connect(d.path)
	if err != nil {
		return err
	}
	if err := prepare(db); err != nil {
		return err
	}
	d.Recovery = &Recovery{Copy: kept, Restored: saved.writeTo(db)}
	d.use(db)
	return nil
}

// quarantine moves a damaged database aside — the file and its rollback
// journal, renamed together so SQLite still pairs them — and returns the copy's
// path. Older copies are removed: one damaged database is worth keeping, a
// collection of them is not.
func quarantine(path string) string {
	if old, _ := filepath.Glob(path + ".corrupt-*"); old != nil {
		for _, f := range old {
			os.Remove(f) //nolint:errcheck
		}
	}
	dst := path + ".corrupt-" + time.Now().Format("20060102-150405")
	if err := os.Rename(path, dst); err != nil {
		return ""
	}
	if _, err := os.Stat(path + "-journal"); err == nil {
		os.Rename(path+"-journal", dst+"-journal") //nolint:errcheck
	}
	for _, sfx := range []string{"-wal", "-shm"} {
		os.Remove(path + sfx) //nolint:errcheck
	}
	return dst
}

// readDamaged reads what it can from a damaged database: a bad page costs the
// rows on it and not the rest. Opened read-only and immutable:
// nothing is written to the copy, and a journal next to it is not replayed.
// Read in table order, without ORDER BY: a damaged index must not cost rows
// the table itself still holds.
func readDamaged(path string) *salvage {
	out := readSalvage(path)
	if out != nil && len(out.configs) > 0 {
		return out
	}
	// Nothing readable. The commonest damage is to the first hundred bytes —
	// the header SQLite needs before it reads anything — with every page after
	// it intact. A copy with a header put back is tried at the page sizes a file
	// of this length can have; the original copy is not touched.
	for _, ps := range []int{4096, 1024, 2048, 8192, 16384, 32768, 65536} {
		fixed, err := withRepairedHeader(path, ps)
		if err != nil {
			continue
		}
		got := readSalvage(fixed)
		os.Remove(fixed) //nolint:errcheck
		if got != nil && len(got.configs) > 0 {
			return got
		}
	}
	return out
}

// withRepairedHeader writes a copy of a database file with a valid SQLite
// header for the given page size. Only what reading needs is set: the page
// size, the formats, UTF-8, the page count; the free list is dropped, which
// costs nothing to a reader.
func withRepairedHeader(path string, pageSize int) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if len(data) < 2*pageSize || len(data)%pageSize != 0 {
		return "", fmt.Errorf("not a file of %d-byte pages", pageSize)
	}
	// Page 1's own b-tree header follows the file header: a table b-tree page,
	// interior (5) or leaf (13). Anything else means more than the header is gone.
	if data[100] != 0x05 && data[100] != 0x0D {
		return "", fmt.Errorf("page 1 is damaged too")
	}
	h := data[:100]
	for i := range h {
		h[i] = 0
	}
	copy(h, "SQLite format 3\x00")
	ps := pageSize
	if ps == 65536 {
		ps = 1
	}
	h[16], h[17] = byte(ps>>8), byte(ps)
	h[18], h[19] = 1, 1              // rollback-journal formats
	h[21], h[22], h[23] = 64, 32, 32 // the payload fractions SQLite requires
	be32 := func(off int, v uint32) {
		h[off], h[off+1], h[off+2], h[off+3] = byte(v>>24), byte(v>>16), byte(v>>8), byte(v)
	}
	be32(24, 1)                          // change counter
	be32(28, uint32(len(data)/pageSize)) // pages, valid while 92 matches 24
	be32(40, 1)                          // schema cookie
	be32(44, 4)                          // schema format
	be32(56, 1)                          // UTF-8
	be32(92, 1)
	be32(96, 3045000)
	dst := path + ".repair"
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		return "", err
	}
	return dst, nil
}

// readSalvage reads the rows of one database file, as far as they read.
func readSalvage(path string) *salvage {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro&immutable=1")
	if err != nil {
		return nil
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	out := &salvage{}
	// SQLite ends a read at the first page it cannot make out. The read goes on
	// after it, at the first row that reads again.
	for after := int64(0); ; {
		last, err := out.readRows(db, after, -1)
		if err == nil {
			break
		}
		next, ok := pastDamage(last, func(id int64) bool {
			_, err := (&salvage{}).readRows(db, id, 1)
			return err == nil
		})
		if !ok {
			break
		}
		after = next
	}
	if rows, err := db.Query(`SELECT started_at, seconds, name, mode, reason, up, down FROM sessions ORDER BY id`); err == nil {
		for rows.Next() {
			var r Session
			if rows.Scan(&r.StartedAt, &r.Seconds, &r.Name, &r.Mode, &r.Reason, &r.Up, &r.Down) == nil {
				out.sessions = append(out.sessions, r)
			}
		}
		rows.Close()
	}
	return out
}

// readRows adds the rows after the given id, up to limit of them (-1: all), and
// returns the id of the last one that was read.
func (s *salvage) readRows(db *sql.DB, after int64, limit int) (last int64, err error) {
	last = after
	rows, err := db.Query(`SELECT id, tab_id, idx, raw, COALESCE(name,''), COALESCE(host,''), COALESCE(port,0),
		COALESCE(network,''), COALESCE(security,''), COALESCE(protocol,'')
		FROM configs WHERE id > ? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return last, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var c salvagedConfig
		if rows.Scan(&id, &c.tab, &c.idx, &c.raw, &c.name, &c.host, &c.port, &c.network, &c.security, &c.protocol) != nil {
			continue
		}
		last = id
		if strings.TrimSpace(c.raw) != "" && c.tab != "" {
			s.configs = append(s.configs, c)
		}
	}
	return last, rows.Err()
}

// pastDamage finds the first id past the bad one from which rows can be read:
// steps that double until one can, then the place between the last two.
func pastDamage(bad int64, reads func(after int64) bool) (int64, bool) {
	good := bad
	for step := int64(1); ; step *= 2 {
		if step > 1<<40 {
			return 0, false
		}
		if good = bad + step; reads(good) {
			break
		}
	}
	for bad+1 < good {
		if mid := bad + (good-bad)/2; reads(mid) {
			good = mid
		} else {
			bad = mid
		}
	}
	return good, true
}

// writeTo writes what was read back into the new database: the
// configurations (their test results start again) and the connection log. The
// measurement history is rebuilt by the next tests.
func (s *salvage) writeTo(db *sql.DB) int {
	if s == nil {
		return 0
	}
	tx, err := db.Begin()
	if err != nil {
		return 0
	}
	n := 0
	if st, err := tx.Prepare(`INSERT INTO configs (tab_id, idx, raw, body_hash, name, host, port, network, security, protocol, ping_err, speed_err)
		VALUES (?,?,?,?,?,?,?,?,?,?,'','')`); err == nil {
		for _, c := range s.configs {
			if _, err := st.Exec(c.tab, c.idx, c.raw, link.DedupHash(c.raw), c.name, c.host, c.port, c.network, c.security, c.protocol); err == nil {
				n++
			}
		}
		st.Close()
	}
	if st, err := tx.Prepare(`INSERT INTO sessions (started_at, seconds, name, mode, reason, up, down) VALUES (?,?,?,?,?,?,?)`); err == nil {
		for _, r := range s.sessions {
			st.Exec(r.StartedAt, r.Seconds, r.Name, r.Mode, r.Reason, r.Up, r.Down) //nolint:errcheck
		}
		st.Close()
	}
	if err := tx.Commit(); err != nil {
		return 0
	}
	return n
}

// compactIfMostlyFree rebuilds the file when most of it is free space. With
// auto_vacuum off the file never shrank: the pages of a big list deleted long
// ago stayed in it, and with secure_delete=fast so did much of their text —
// configurations, keys and passwords the user had removed. VACUUM is one
// transaction under the rollback journal, so an interrupted one leaves the old
// file as it was.
func compactIfMostlyFree(db *sql.DB) {
	var pages, free, size int64
	if db.QueryRow(`PRAGMA page_count`).Scan(&pages) != nil || db.QueryRow(`PRAGMA freelist_count`).Scan(&free) != nil ||
		db.QueryRow(`PRAGMA page_size`).Scan(&size) != nil {
		return
	}
	if free*size < compactMinFree || free*2 < pages {
		return
	}
	start := time.Now()
	if _, err := db.Exec(`VACUUM`); err != nil {
		Logf("warning", "configuration database: compaction failed: %v", err)
		return
	}
	Logf("info", "configuration database compacted: %d MB of free space returned in %s", free*size>>20, time.Since(start).Round(time.Millisecond))
}

// compactMinFree is the free space worth a rebuild (a variable for the tests).
var compactMinFree int64 = 20 << 20
