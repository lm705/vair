package core

import (
	"context"
	"database/sql"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"vair/internal/link"

	"vair/internal/osutil"
)

// configStore is configs.db: the tabs' configurations on disk. Every read of
// them is served from memory (state.tabEntries); the file is read once, at a
// start, and written after every change.
//
// Rollback-journal (DELETE) mode: a single file. A writer briefly takes an
// exclusive lock, so writes are kept short — a big list goes in parts, test
// results in batches. Our own writers take turns through writeMu;
// busy_timeout is the backstop for a reader meeting one.
type configStore struct {
	db      *sql.DB
	writeMu sync.Mutex
	// tested are the configurations with a result not yet on disk, by tab:
	// written a batch at a time, since in this journal mode every transaction
	// is a flush of the disk and a test of a big tab gives 200k results. The
	// configurations themselves and not their numbers: a list that was refreshed,
	// moved or deduplicated between a result and its writing gives the number to
	// another one, and that one got the result.
	resMu  sync.Mutex
	tested map[string]map[*ConfigEntry]bool
}

var store *configStore

// configDBPath returns the on-disk DB path (data/configs.db). Uses osutil.AppDir() so
// tests (TestMain in testsetup_test.go redirects LOCALAPPDATA/APPDATA to temp)
// never touch the real DB — the isolation that guards data after past incidents.
func configDBPath() string { return osutil.DataPath("configs.db") }

// Schema notes: we store the node's dedup key as a compact 64-bit body_hash, NOT
// the full body text (which nearly duplicated raw). The dedup-"hide" view filter
// compares hashes. Indexing an 8-byte integer instead of a ~200-byte string cuts
// the largest index — and the column — by ~20×.
const configSchema = nodeStatsSchema + sessionsSchema + `
CREATE TABLE IF NOT EXISTS configs (
	id          INTEGER PRIMARY KEY,
	tab_id      TEXT    NOT NULL,
	idx         INTEGER NOT NULL,
	raw         TEXT    NOT NULL,
	body_hash   INTEGER NOT NULL DEFAULT 0,
	name        TEXT,
	host        TEXT,
	port        INTEGER,
	network     TEXT,
	security    TEXT,
	protocol    TEXT,
	ping        INTEGER NOT NULL DEFAULT -1,
	ping_status TEXT    NOT NULL DEFAULT 'pending',
	ping_err    TEXT,
	speed       REAL    NOT NULL DEFAULT 0,
	speed_status TEXT   NOT NULL DEFAULT 'pending',
	speed_err   TEXT,
	speed_live  REAL    NOT NULL DEFAULT 0,
	src         INTEGER NOT NULL DEFAULT 0
);
`

// configIndexes is applied AFTER the body_hash migration, since one index
// references body_hash (which an old DB gains only during migration).
//
// Only TWO indexes: idx (covers the default sort + the keyset fast path + the
// tab_id filter) and body_hash (dedup-hide + the tab_id filter). We deliberately
// do NOT index ping/speed: the window's ORDER BY wraps them in a CASE (live rows
// before dead, etc.) which SQLite can't satisfy from an index anyway — it always
// builds a temp b-tree. Those indexes were never used by any query, yet cost
// ~2× the insert/delete work and ~16 MB. The legacy DROPs below remove them from
// existing DBs.
const configIndexes = `
DROP INDEX IF EXISTS idx_configs_tab_ping;
DROP INDEX IF EXISTS idx_configs_tab_speed;
CREATE INDEX IF NOT EXISTS idx_configs_tab_idx      ON configs(tab_id, idx);
CREATE INDEX IF NOT EXISTS idx_configs_tab_bodyhash ON configs(tab_id, body_hash);
`

// hashBody is the dedup key: a 64-bit FNV-1a hash of the node's CANONICAL
// identity (see link.DedupKey — parameter order, transport aliases and omitted
// defaults are normalised away, so the same server written two ways hashes
// alike). Stored as INTEGER. Collisions are astronomically unlikely and would at
// worst hide one non-duplicate row in the dedup view.
func hashBody(raw string) int64 {
	h := fnv.New64a()
	h.Write([]byte(link.DedupKey(raw)))
	return int64(h.Sum64())
}

// nodeKey is hashBody for the window: two configurations with one key are the
// same server, whatever they are called and however their links are written. A
// string, because JavaScript does not hold 64 bits in a number.
func nodeKey(raw string) string {
	return strconv.FormatUint(uint64(hashBody(raw)), 36)
}

// openConfigStore opens (creating if needed) the config DB and applies the schema.
func openConfigStore() (*configStore, error) {
	if err := os.MkdirAll(osutil.AppDir(), 0755); err != nil {
		return nil, err
	}
	// journal_mode(DELETE) — the 1.10 choice (deliberately NOT WAL: a single file
	// on disk, no persistent -wal/-shm sidecars). With synchronous(FULL) this is
	// crash-SAFE: a kill mid-write leaves the rollback -journal, which SQLite
	// replays on the next open to roll the incomplete transaction back — no
	// corruption. The corruption we saw came NOT from DELETE mode but from
	// replaceTabConfigs downgrading to `synchronous=OFF` during bulk loads (a
	// hard kill then left the main file half-written with no journal to recover);
	// that downgrade is removed.
	//
	// auto_vacuum=NONE (was incremental): the incremental pointer-map is the
	// structure that was corrupting ("Bad ptr map entry ...") when a huge write
	// or the follow-up `PRAGMA incremental_vacuum` got killed mid-flight — it
	// rewrites ptr-map pages on every size change, a wide interrupt window on a
	// 260k-row paste. Without it there's no ptr map to corrupt; freed pages are
	// reused by later inserts instead of returned to the OS (fine for a config
	// store — disk is cheap, and a shrink is rare). No per-write vacuum anymore.
	//
	// secure_delete(fast): a deleted row is overwritten where that costs no
	// extra writes, rather than left readable in the file. The connection log is
	// cleared with the full setting (clearSessions).
	dsn := "file:" + filepath.ToSlash(configDBPath()) +
		"?_pragma=busy_timeout(5000)&_pragma=journal_mode(DELETE)&_pragma=synchronous(FULL)" +
		"&_pragma=auto_vacuum(none)&_pragma=secure_delete(fast)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Crash-recovery: if the on-disk DB is corrupt ("database disk image is
	// malformed" — e.g. the process was killed mid-write), every read fails and
	// the app shows 0 configs forever. Detect it up front, move the damaged file
	// aside, read what can still be read from it, and start a new one with that
	// (dbrecover.go). It used to be deleted, and the user's own tabs with it.
	var salvage *dbSalvage
	recovered := false
	if dbLooksCorrupt(db) {
		db.Close()
		bad := configDBPath()
		copyPath := quarantineCorruptDB(bad)
		if copyPath != "" {
			salvage = salvageDB(copyPath)
		} else {
			// It could not even be renamed: removing it is the only way left to
			// a usable program.
			for _, sfx := range []string{"", "-journal", "-wal", "-shm"} {
				os.Remove(bad + sfx)
			}
		}
		recovered = true
		dbRecovery = &struct {
			copy     string
			salvaged int
		}{copy: copyPath}
		fmt.Fprintf(os.Stderr, "⚠ config DB was damaged — kept as %q, starting a new one\n", copyPath)
		if db, err = sql.Open("sqlite", dsn); err != nil {
			return nil, err
		}
	}
	// Serialize init on one connection so the pragmas below run on the same conn;
	// bump to several connections afterwards for concurrent reads.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(configSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	migrateBodyHash(db)                      // legacy `body TEXT` column → compact body_hash (one-time)
	migrateDedupKeys(db)                     // rehash when the dedup algorithm changes (one-time)
	if !columnExists(db, "configs", "src") { // before 3.2.0; 0 is "not known"
		if _, err := db.Exec(`ALTER TABLE configs ADD COLUMN src INTEGER NOT NULL DEFAULT 0`); err != nil {
			db.Close()
			return nil, fmt.Errorf("add src: %w", err)
		}
	}
	if _, err := db.Exec(configIndexes); err != nil {
		db.Close()
		return nil, fmt.Errorf("indexes: %w", err)
	}
	if recovered {
		dbRecovery.salvaged = restoreSalvage(db, salvage)
	} else {
		compactIfMostlyFree(db)
	}
	// No VACUUM / auto_vacuum conversion here anymore: converting auto_vacuum
	// requires a full-file VACUUM (rewrites everything — minutes on a big DB and
	// a wide corruption window if killed). We keep whatever mode the file already
	// has; fresh files are created with auto_vacuum=NONE (see DSN). A legacy
	// incremental DB just keeps its ptr map — we simply never actively vacuum it.
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	// Read the measurement history into memory once. Ranking consults it for
	// every candidate in the pool, and a query per candidate would turn one
	// decision into thousands of round trips.
	loadNodeStats(db)
	return &configStore{db: db}, nil
}

// dbLooksCorrupt does a CHEAP probe (no full-DB scan — quick_check on a large
// file added seconds to startup). Reads the schema header + one row; a
// malformed image fails these with "malformed"/"not a database". This catches
// the header/root-corruption case immediately; any deeper page corruption
// surfaces later as a read error, which the callers already handle by falling
// back to an empty tab (never a crash). A brand-new/empty file passes.
func dbLooksCorrupt(db *sql.DB) bool {
	isCorrupt := func(err error) bool {
		if err == nil {
			return false
		}
		e := strings.ToLower(err.Error())
		return strings.Contains(e, "malformed") || strings.Contains(e, "not a database") ||
			strings.Contains(e, "disk image")
	}
	var v int
	if err := db.QueryRow(`PRAGMA schema_version`).Scan(&v); isCorrupt(err) {
		return true
	}
	// Touch the configs btree root (fast: LIMIT 1). Ignore "no such table" (a
	// fresh DB before the schema exec) — only a corruption error counts.
	var x int
	err := db.QueryRow(`SELECT 1 FROM configs LIMIT 1`).Scan(&x)
	if err != nil && err != sql.ErrNoRows && !strings.Contains(strings.ToLower(err.Error()), "no such table") {
		return isCorrupt(err)
	}
	return false
}

// columnExists reports whether a table has a given column. Reads the result-set
// column names from a zero-row SELECT — reliable across drivers (modernc's PRAGMA
// table_info scanning was flaky).
func columnExists(db *sql.DB, table, col string) bool {
	rows, err := db.Query(`SELECT * FROM "` + table + `" LIMIT 0`)
	if err != nil {
		return false
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return false
	}
	for _, c := range cols {
		if c == col {
			return true
		}
	}
	return false
}

// migrateBodyHash upgrades a legacy DB (a `body TEXT` column + its big index) to
// the compact `body_hash` integer. Additive and crash-safe: rows are never
// deleted; it adds the column, fills it from raw, swaps the index, then drops the
// old column (best-effort — if DROP COLUMN isn't supported the column just
// lingers, harmless). A fresh DB already has body_hash → no-op.
func migrateBodyHash(db *sql.DB) (migrated bool) {
	// Migration is complete only once the legacy `body` column is gone. A fresh DB
	// never has it; a finished migration has dropped it.
	if !columnExists(db, "configs", "body") {
		return false
	}
	fmt.Fprintf(os.Stderr, "config store: migrating body→body_hash (one-time)…\n")
	if !columnExists(db, "configs", "body_hash") {
		if _, err := db.Exec(`ALTER TABLE configs ADD COLUMN body_hash INTEGER NOT NULL DEFAULT 0`); err != nil {
			fmt.Fprintf(os.Stderr, "⚠ add body_hash: %v\n", err)
			return false
		}
	}
	// Fill body_hash from raw for still-unset rows, walking by id in chunks (O(n);
	// each chunk its own transaction, WAL truncated between so the migration
	// doesn't bloat it). The body_hash=0 filter makes a resumed/repeat run cheap.
	var lastID int64
	for {
		rows, err := db.Query(`SELECT id, raw FROM configs WHERE body_hash=0 AND id > ? ORDER BY id LIMIT 5000`, lastID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "⚠ migrate scan: %v\n", err)
			return
		}
		type kv struct {
			id  int64
			raw string
		}
		var batch []kv
		for rows.Next() {
			var r kv
			if rows.Scan(&r.id, &r.raw) == nil {
				batch = append(batch, r)
			}
		}
		rows.Close()
		if len(batch) == 0 {
			break
		}
		tx, err := db.Begin()
		if err != nil {
			fmt.Fprintf(os.Stderr, "⚠ migrate tx: %v\n", err)
			return
		}
		st, _ := tx.Prepare(`UPDATE configs SET body_hash=? WHERE id=?`)
		for _, r := range batch {
			h := hashBody(r.raw)
			if h == 0 {
				h = 1 // keep 0 reserved as "unset" so a resumed run is correct
			}
			st.Exec(h, r.id)
			lastID = r.id
		}
		st.Close()
		tx.Commit()
	}
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_configs_tab_bodyhash ON configs(tab_id, body_hash)`)
	db.Exec(`DROP INDEX IF EXISTS idx_configs_tab_body`)
	if _, err := db.Exec(`ALTER TABLE configs DROP COLUMN body`); err != nil {
		// Old SQLite without DROP COLUMN: rebuild the table without body so the
		// migration still completes (and won't re-run every startup).
		fmt.Fprintf(os.Stderr, "config store: DROP COLUMN unsupported (%v), rebuilding table…\n", err)
		rebuildWithoutBody(db)
	}
	return true
}

// dedupKeyVersion is bumped whenever link.DedupKey's output changes, so an existing
// DB's stored body_hash values (computed by the OLD algorithm) get recomputed
// once at startup. Without this, dedup would silently keep using stale hashes.
//
//	1 — pre-2.2: FNV of the raw body (URL minus "#name")
//	2 — 2.2.0:   FNV of the canonical identity (see internal/link/dedup.go)
//	3 — 3.0.0:   + VLESS Encryption, xhttp extra=, fm=, ech=, pqv=, gRPC
//	             authority=, vmess insecure/pcs/vcn; security=false read as
//	             none. Only links carrying one of them get another key.
//	4 — 3.2.0:   + port hopping, headerType=, the gRPC/xhttp mode, the mKCP
//	             seed; parameters with a ";" or a bad escape are read.
const dedupKeyVersion = 4

// migrateDedupKeys recomputes body_hash for every row when the DB was written
// with an older dedup algorithm, then records the new version in the DB's
// user_version. Chunked by id like migrateBodyHash so a huge table doesn't build
// one giant transaction, and idempotent: an interrupted run simply resumes
// (user_version is only written after a full pass).
//
// The measurement history is kept by the same hash (nodestats.go), so a server
// that gets another one takes a copy of its history along. A copy, because two
// links that used to be one server may now be two.
func migrateDedupKeys(db *sql.DB) {
	var ver int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil {
		return // can't tell — leave the data alone
	}
	if ver >= dedupKeyVersion {
		return
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM configs`).Scan(&n); err == nil && n > 0 {
		fmt.Fprintf(os.Stderr, "config store: recomputing dedup keys for %d configs (one-time)…\n", n)
	}
	migrateNodeStats(db) // the copy below names every column
	type row struct {
		id, hash int64
		raw      string
	}
	var lastID int64
	for {
		rows, err := db.Query(`SELECT id, body_hash, raw FROM configs WHERE id > ? ORDER BY id LIMIT 5000`, lastID)
		if err != nil {
			return
		}
		batch := make([]row, 0, 5000)
		for rows.Next() {
			var r row
			if rows.Scan(&r.id, &r.hash, &r.raw) == nil {
				batch = append(batch, r)
			}
		}
		rows.Close()
		if len(batch) == 0 {
			break
		}
		tx, err := db.Begin()
		if err != nil {
			return
		}
		st, err := tx.Prepare(`UPDATE configs SET body_hash=? WHERE id=?`)
		if err != nil {
			tx.Rollback() //nolint:errcheck
			return
		}
		history, err := tx.Prepare(copyNodeStatSQL)
		if err != nil {
			tx.Rollback() //nolint:errcheck
			return
		}
		for _, r := range batch {
			h := hashBody(r.raw)
			if h == 0 {
				h = 1 // 0 stays reserved as "unset" (see migrateBodyHash)
			}
			lastID = r.id
			if h == r.hash {
				continue
			}
			st.Exec(h, r.id)        //nolint:errcheck
			history.Exec(h, r.hash) //nolint:errcheck
		}
		st.Close()
		history.Close()
		tx.Commit() //nolint:errcheck
	}
	db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, dedupKeyVersion)) //nolint:errcheck
}

// rebuildWithoutBody recreates `configs` without the legacy body column (fallback
// when ALTER TABLE DROP COLUMN isn't available). Runs in one transaction.
func rebuildWithoutBody(db *sql.DB) {
	tx, err := db.Begin()
	if err != nil {
		return
	}
	stmts := []string{
		`CREATE TABLE configs_new (
			id INTEGER PRIMARY KEY, tab_id TEXT NOT NULL, idx INTEGER NOT NULL, raw TEXT NOT NULL,
			body_hash INTEGER NOT NULL DEFAULT 0, name TEXT, host TEXT, port INTEGER, network TEXT,
			security TEXT, protocol TEXT, ping INTEGER NOT NULL DEFAULT -1, ping_status TEXT NOT NULL DEFAULT 'pending',
			ping_err TEXT, speed REAL NOT NULL DEFAULT 0, speed_status TEXT NOT NULL DEFAULT 'pending',
			speed_err TEXT, speed_live REAL NOT NULL DEFAULT 0)`,
		`INSERT INTO configs_new SELECT id, tab_id, idx, raw, body_hash, name, host, port, network, security,
			protocol, ping, ping_status, ping_err, speed, speed_status, speed_err, speed_live FROM configs`,
		`DROP TABLE configs`,
		`ALTER TABLE configs_new RENAME TO configs`,
	}
	for _, s := range stmts {
		if _, err := tx.Exec(s); err != nil {
			tx.Rollback()
			fmt.Fprintf(os.Stderr, "⚠ rebuild: %v\n", err)
			return
		}
	}
	tx.Commit()
}

// dbPersist writes a tab to configs.db as it is in memory.
//
// A tab of the user's own configurations is written in one transaction: they
// exist nowhere else, and the write in parts — the old rows deleted, the new
// ones committed thirty thousand at a time — left such a tab empty or half
// written when the program was killed in between. A tab with a source keeps
// the write in parts; it is fetched again, and a huge list writes faster so.
func dbPersist(tabID string) {
	if store == nil {
		return
	}
	if err := store.rewriteTab(tabID, rowsNow(tabID), !tabHasSource(tabID), nil); err != nil {
		vlog("warning", "the configurations of a tab could not be saved: %v", err)
	}
}

// rowsNow gives rewriteTab the tab's rows as they are when its turn comes, not
// when it was asked for: a write that waited behind another put back what had
// changed meanwhile.
func rowsNow(tabID string) func() ([]*ConfigEntry, bool) {
	return func() ([]*ConfigEntry, bool) {
		state.mu.RLock()
		defer state.mu.RUnlock()
		return slices.Clone(state.tabEntries[tabID]), tabLocked(tabID) != nil
	}
}

// tabHasSource says whether a tab's configurations can be loaded again from
// somewhere: SOURCES, or a tab with links, files or a GitHub import.
func tabHasSource(tabID string) bool {
	if tabID == "main" {
		return true
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	t := tabLocked(tabID)
	return t != nil && (len(t.SourceURLs) > 0 || len(t.SourceFiles) > 0 || t.gitHubReady())
}

// ── write ───────────────────────────────────────────────────────────────────

// replaceTabConfigs replaces every row of a tab with the given ones, in parts.
func (s *configStore) replaceTabConfigs(tabID string, entries []*ConfigEntry) error {
	return s.rewriteTab(tabID, rowsAsGiven(entries), false, nil)
}

// rewriteTabAtomic is replaceTabConfigs as one transaction: the old rows go
// and the new ones arrive together or not at all.
func (s *configStore) rewriteTabAtomic(tabID string, entries []*ConfigEntry) error {
	return s.rewriteTab(tabID, rowsAsGiven(entries), true, nil)
}

func rowsAsGiven(entries []*ConfigEntry) func() ([]*ConfigEntry, bool) {
	return func() ([]*ConfigEntry, bool) { return entries, true }
}

// rewriteTab does both. rows is asked for the rows once the write's turn has
// come, and says whether there is still a tab to write them for. progress, when
// given, is told how many are in after every batch — the import's count of
// configurations saved.
func (s *configStore) rewriteTab(tabID string, rows func() ([]*ConfigEntry, bool), atomicTx bool, progress func(n int)) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	// The rows carry their results.
	s.resMu.Lock()
	delete(s.tested, tabID)
	s.resMu.Unlock()
	entries, ok := rows()
	if !ok {
		return nil
	}
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	// The whole tab goes in one statement (index-driven, fast). Atomic: inside
	// the transaction below instead.
	if !atomicTx {
		if _, err := conn.ExecContext(ctx, `DELETE FROM configs WHERE tab_id = ?`, tabID); err != nil {
			return err
		}
	}
	// Rows go in multi-row statements (one Exec of `VALUES (…),(…),…` is
	// dramatically faster than one per row in the pure-Go driver), committed
	// every ~30k: one huge transaction leaves a rollback journal of 100 MB and
	// more, and a kill in the middle of it a slow rollback at the next start.
	const nCols = 18
	const batch = 900 // 18×900 = 16200 binds, under SQLite's 32766 cap
	const commitEvery = 30000
	rowPH := "(?" + strings.Repeat(",?", nCols-1) + ")"
	const insertPrefix = `INSERT INTO configs
		(tab_id, idx, raw, body_hash, name, host, port, network, security, protocol,
		 ping, ping_status, ping_err, speed, speed_status, speed_err, speed_live, src) VALUES `

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if atomicTx {
		if _, err := tx.ExecContext(ctx, `DELETE FROM configs WHERE tab_id = ?`, tabID); err != nil {
			tx.Rollback()
			return err
		}
	}
	sinceCommit := 0
	flush := func(chunk []*ConfigEntry) error {
		if len(chunk) == 0 {
			return nil
		}
		phs := make([]string, len(chunk))
		args := make([]interface{}, 0, len(chunk)*nCols)
		for i := range chunk {
			e := chunk[i].snap()
			phs[i] = rowPH
			args = append(args, tabID, e.Index, e.Raw, hashBody(e.Raw),
				e.Name, e.Host, e.Port, e.Network, e.Security, e.Protocol,
				e.Delay, string(e.PingStatus), e.PingErr,
				e.SpeedMBps, string(e.SpeedStatus), e.SpeedErr, e.SpeedLive, e.Src)
		}
		_, err := tx.ExecContext(ctx, insertPrefix+strings.Join(phs, ","), args...)
		return err
	}
	for i := 0; i < len(entries); i += batch {
		end := i + batch
		if end > len(entries) {
			end = len(entries)
		}
		if err := flush(entries[i:end]); err != nil {
			tx.Rollback()
			return err
		}
		if progress != nil {
			progress(end)
		}
		sinceCommit += end - i
		if !atomicTx && sinceCommit >= commitEvery {
			if err := tx.Commit(); err != nil {
				return err
			}
			if tx, err = conn.BeginTx(ctx, nil); err != nil {
				return err
			}
			sinceCommit = 0
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// No incremental_vacuum: with auto_vacuum=NONE there's no ptr map to walk,
	// and it was a corruption vector on interrupt. Freed pages are reused by the
	// next insert instead of returned to the OS.
	return nil
}

// deleteTabRows removes every config of a tab (e.g. tab closed / sources cleared).
func (s *configStore) deleteTabRows(tabID string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.Exec(`DELETE FROM configs WHERE tab_id = ?`, tabID)
	return err
}

// distinctTabIDs returns every tab_id that currently has at least one config
// row (used to recover tabs whose metadata was lost from tabs.json).
func (s *configStore) distinctTabIDs() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT tab_id FROM configs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil && id != "" {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

// deleteEntriesByIdx removes just the given rows of a tab (by idx) in chunks,
// without rewriting the rows that stay. Backs "delete selected" — far faster than
// replacing the whole tab when only a few rows of a large tab are removed. The
// surviving rows keep their idx (gaps are fine: the in-memory store and every
// index consumer look entries up by idx, not by array position).
func (s *configStore) deleteEntriesByIdx(tabID string, idxs []int) error {
	if len(idxs) == 0 {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	const chunk = 4000
	for off := 0; off < len(idxs); off += chunk {
		end := off + chunk
		if end > len(idxs) {
			end = len(idxs)
		}
		part := idxs[off:end]
		ph := make([]string, len(part))
		args := make([]interface{}, 0, len(part)+1)
		args = append(args, tabID)
		for i, ix := range part {
			ph[i] = "?"
			args = append(args, ix)
		}
		if _, err := s.db.Exec(`DELETE FROM configs WHERE tab_id=? AND idx IN (`+strings.Join(ph, ",")+`)`, args...); err != nil {
			return err
		}
	}
	return nil
}

// deleteGoneTabs removes the rows of every tab there no longer is.
func (s *configStore) deleteGoneTabs() {
	ids, err := s.distinctTabIDs()
	if err != nil {
		vlog("warning", "the database could not be asked for its tabs: %v", err)
		return
	}
	for _, id := range ids {
		state.mu.RLock()
		there := tabLocked(id) != nil
		state.mu.RUnlock()
		if there {
			continue
		}
		if err := s.deleteTabRows(id); err != nil {
			vlog("warning", "rows of a tab that is gone could not be deleted: %v", err)
		}
	}
}

// queueResult marks a configuration's results for the next batched write.
func (s *configStore) queueResult(tabID string, e *ConfigEntry) {
	if s == nil {
		return
	}
	s.resMu.Lock()
	defer s.resMu.Unlock()
	if s.tested == nil {
		s.tested = map[string]map[*ConfigEntry]bool{}
	}
	if s.tested[tabID] == nil {
		s.tested[tabID] = map[*ConfigEntry]bool{}
	}
	s.tested[tabID][e] = true
}

// flushResults writes the results waiting for it in one transaction: what each
// configuration still in its tab shows now, to the row it has now. Safe to call
// with nothing pending (no-op) and with a nil store.
func (s *configStore) flushResults() {
	if s == nil {
		return
	}
	s.resMu.Lock()
	n := len(s.tested)
	s.resMu.Unlock()
	if n == 0 {
		return
	}
	// The in-memory entries were already mutated by the test; drop the cached sort
	// order so a ping/speed-sorted view re-orders with the fresh results.
	memInvalidate("")
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.resMu.Lock()
	tested := s.tested
	s.tested = nil
	s.resMu.Unlock()
	rows := map[string][]ConfigEntry{}
	state.mu.RLock()
	for tabID, es := range tested {
		for _, e := range state.tabEntries[tabID] {
			if es[e] {
				rows[tabID] = append(rows[tabID], e.snap())
			}
		}
	}
	state.mu.RUnlock()
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	st, err := tx.Prepare(`UPDATE configs SET ping=?, ping_status=?, ping_err=?,
		speed=?, speed_status=?, speed_err=?, speed_live=? WHERE tab_id=? AND idx=?`)
	if err != nil {
		tx.Rollback() //nolint:errcheck
		return
	}
	for tabID, es := range rows {
		for i := range es {
			e := &es[i]
			st.Exec(e.Delay, string(e.PingStatus), e.PingErr, //nolint:errcheck
				e.SpeedMBps, string(e.SpeedStatus), e.SpeedErr, e.SpeedLive, tabID, e.Index)
		}
	}
	st.Close()
	tx.Commit() //nolint:errcheck

	// Same cadence, separate transaction: a failure to persist the history must
	// never cost the test results, which are what the user is looking at.
	flushNodeStats(s.db)
}

// resultFlusher periodically flushes buffered test results. Started once in
// production (not in tests). The ~400ms cadence bounds how stale a switched-to
// tab's results can be during a running test.
func (s *configStore) resultFlusher() {
	for range time.Tick(400 * time.Millisecond) {
		s.flushResults()
	}
}

// ── read ────────────────────────────────────────────────────────────────────

// windowQuery describes a window request: sort + filter + dedup + favorites +
// the [offset, offset+limit) slice. Mirrors what the client-side rebuildTable +
// matches() + sort comparator used to do, now done in SQL.
type windowQuery struct {
	sort      string   // "idx" (default) | "ping" | "speed"
	filter    string   // free-text search (name/host/network/security/protocol)
	proto     []string // type-pill filter (chip protocols: vless, ss2022, …); empty = all
	dedupHide bool     // hide body-duplicates (keep first by idx)
	exclude   []string // per-tab exclude filter — a VIEW filter (hides matching configs
	// on read; the store keeps them, so toggling it is instant both ways)
	favorites []string // raw URLs that float to the top
	offset    int
	limit     int
}

func (s *configStore) tabCount(tabID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM configs WHERE tab_id=?`, tabID).Scan(&n)
	return n, err
}

// windowCols is the column list every window/entry read scans, in order.
const windowCols = `idx, raw, name, host, port, network, security, protocol,
	ping, ping_status, ping_err, speed, speed_status, speed_err, speed_live, src`

// scanWindowRows reads rows selected with windowCols into ConfigEntry values.
func scanWindowRows(r *sql.Rows) ([]ConfigEntry, error) {
	defer r.Close()
	var rows []ConfigEntry
	for r.Next() {
		var e ConfigEntry
		var ps, ss string
		if err := r.Scan(&e.Index, &e.Raw, &e.Name, &e.Host, &e.Port, &e.Network, &e.Security, &e.Protocol,
			&e.Delay, &ps, &e.PingErr, &e.SpeedMBps, &ss, &e.SpeedErr, &e.SpeedLive, &e.Src); err != nil {
			return nil, err
		}
		// A test cut off by the end of the program is not one under way.
		if e.PingStatus = Status(ps); e.PingStatus == StatusTestingPing {
			e.PingStatus = StatusPending
		}
		if e.SpeedStatus = Status(ss); e.SpeedStatus == StatusTestingSpeed {
			e.SpeedStatus = StatusPending
		}
		rows = append(rows, e)
	}
	return rows, r.Err()
}

// allEntriesOrdered loads every entry of a tab in idx order as fresh
// *ConfigEntry. Used by "test all" and other whole-tab consumers.
func (s *configStore) allEntriesOrdered(tabID string) ([]*ConfigEntry, error) {
	r, err := s.db.Query(`SELECT `+windowCols+` FROM configs WHERE tab_id=? ORDER BY idx ASC`, tabID)
	if err != nil {
		return nil, err
	}
	vals, err := scanWindowRows(r)
	if err != nil {
		return nil, err
	}
	out := make([]*ConfigEntry, len(vals))
	for i := range vals {
		e := vals[i]
		out[i] = &e
	}
	return out, nil
}

// resetTabResults clears every ping/speed result of a tab back to pending (used
// by the sourceless-tab auto-refresh, which "reloads" by resetting in place).
func (s *configStore) resetTabResults(tabID string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.Exec(`UPDATE configs SET ping=-1, ping_status='pending', ping_err='',
		speed=0, speed_status='pending', speed_err='', speed_live=0 WHERE tab_id=?`, tabID)
	return err
}

// updateName rewrites a config's display name (used by rename).
func (s *configStore) updateName(tabID string, idx int, name, raw string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	// body_hash, not the legacy `body` column (dropped by rebuildWithoutBody) —
	// writing to `body` failed with "no such column" on every rebuilt DB.
	_, err := s.db.Exec(`UPDATE configs SET name=?, raw=?, body_hash=? WHERE tab_id=? AND idx=?`,
		name, raw, hashBody(raw), tabID, idx)
	return err
}
