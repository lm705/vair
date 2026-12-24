// Package configdb is configs.db: the tabs' configurations on disk, and beside
// them the measurement history and the log of sessions.
//
// The file is read once, at a start, and written after every change; the
// program works on what it holds in memory.
package configdb

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite"

	"vair/internal/history"
)

// Logf is where the package says what it did; core points it at the log.
var Logf = func(level, format string, args ...interface{}) {}

// DB is the open database.
//
// Rollback-journal (DELETE) mode: a single file. A writer briefly takes an
// exclusive lock, so writes are kept short — a big list goes in parts, test
// results in batches. Our own writers take turns through mu; busy_timeout is
// the backstop for a reader meeting one.
type DB struct {
	db *sql.DB
	mu sync.Mutex
	// Recovery is set when the file was damaged and a new one was started.
	Recovery *Recovery
}

// Schema notes: we store the node's dedup key as a compact 64-bit body_hash, NOT
// the full body text (which nearly duplicated raw). It is the key the
// measurement history goes by: migrateDedupKeys finds the old one here.
const schema = history.Schema + sessionsSchema + `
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

// indexes is applied AFTER the body_hash migration, since one index
// references body_hash (which an old DB gains only during migration).
//
// Only TWO indexes: idx (the order a tab is read in + the tab_id filter) and
// body_hash. We deliberately
// do NOT index ping/speed: the window's ORDER BY wraps them in a CASE (live rows
// before dead, etc.) which SQLite can't satisfy from an index anyway — it always
// builds a temp b-tree. Those indexes were never used by any query, yet cost
// ~2× the insert/delete work and ~16 MB. The legacy DROPs below remove them from
// existing DBs.
const indexes = `
DROP INDEX IF EXISTS idx_configs_tab_ping;
DROP INDEX IF EXISTS idx_configs_tab_speed;
CREATE INDEX IF NOT EXISTS idx_configs_tab_idx      ON configs(tab_id, idx);
CREATE INDEX IF NOT EXISTS idx_configs_tab_bodyhash ON configs(tab_id, body_hash);
`

// Open opens the database at path, creating it if needed, and brings one of an
// older version up to date.
func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	// journal_mode(DELETE) — the 1.10 choice (deliberately NOT WAL: a single file
	// on disk, no persistent -wal/-shm sidecars). With synchronous(FULL) this is
	// crash-SAFE: a kill mid-write leaves the rollback -journal, which SQLite
	// replays on the next open to roll the incomplete transaction back. No write
	// may lower it, bulk loads included: a kill during one with synchronous(OFF)
	// left the file half-written and nothing to recover it from.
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
	// cleared with the full setting (ClearSessions).
	dsn := "file:" + filepath.ToSlash(path) +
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
	// (recover.go). It used to be deleted, and the user's own tabs with it.
	var saved *salvage
	var recovery *Recovery
	if looksDamaged(db) {
		db.Close()
		copyPath := quarantine(path)
		if copyPath != "" {
			saved = readDamaged(copyPath)
		} else {
			// It could not even be renamed: removing it is the only way left to
			// a usable program.
			for _, sfx := range []string{"", "-journal", "-wal", "-shm"} {
				os.Remove(path + sfx) //nolint:errcheck
			}
		}
		recovery = &Recovery{Copy: copyPath}
		fmt.Fprintf(os.Stderr, "⚠ config DB was damaged — kept as %q, starting a new one\n", copyPath)
		if db, err = sql.Open("sqlite", dsn); err != nil {
			return nil, err
		}
	}
	// Serialize init on one connection so the pragmas below run on the same conn;
	// bump to several connections afterwards for concurrent reads.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	migrateBodyHash(db)                      // legacy `body TEXT` column → compact body_hash (one-time)
	migrateDedupKeys(db)                     // rehash when the dedup algorithm changes (one-time)
	if !columnExists(db, "configs", "src") { // before 3.1.1; 0 is "not known"
		if _, err := db.Exec(`ALTER TABLE configs ADD COLUMN src INTEGER NOT NULL DEFAULT 0`); err != nil {
			db.Close()
			return nil, fmt.Errorf("add src: %w", err)
		}
	}
	if _, err := db.Exec(indexes); err != nil {
		db.Close()
		return nil, fmt.Errorf("indexes: %w", err)
	}
	if recovery != nil {
		recovery.Restored = saved.writeTo(db)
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
	Logf("info", "measurement history: %d server(s)", history.Load(db))
	return &DB{db: db, Recovery: recovery}, nil
}

func (d *DB) Close() error { return d.db.Close() }

// looksDamaged does a CHEAP probe (no full-DB scan — quick_check on a large
// file added seconds to startup). Reads the schema header + one row; a
// malformed image fails these with "malformed"/"not a database". This catches
// the header/root-corruption case immediately; any deeper page corruption
// surfaces later as a read error, which the callers already handle by falling
// back to an empty tab (never a crash). A brand-new/empty file passes.
func looksDamaged(db *sql.DB) bool {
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
