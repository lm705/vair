package configdb

import (
	"database/sql"
	"fmt"
	"os"

	"vair/internal/history"
	"vair/internal/link"
)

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
	// each chunk its own transaction, so the journal stays small). The body_hash=0 filter makes a resumed/repeat run cheap.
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
			h := link.DedupHash(r.raw)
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
//	4 — 3.1.1:   + port hopping, headerType=, the gRPC/xhttp mode, the mKCP
//	             seed; parameters with a ";" or a bad escape are read.
const dedupKeyVersion = 4

// migrateDedupKeys recomputes body_hash for every row when the DB was written
// with an older dedup algorithm, then records the new version in the DB's
// user_version. Chunked by id like migrateBodyHash so a huge table doesn't build
// one giant transaction, and idempotent: an interrupted run simply resumes
// (user_version is only written after a full pass).
//
// The measurement history is kept by the same hash (internal/history), so a server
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
	history.Migrate(db) // the copy below names every column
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
		past, err := tx.Prepare(history.CopySQL)
		if err != nil {
			tx.Rollback() //nolint:errcheck
			return
		}
		for _, r := range batch {
			h := link.DedupHash(r.raw)
			if h == 0 {
				h = 1 // 0 stays reserved as "unset" (see migrateBodyHash)
			}
			lastID = r.id
			if h == r.hash {
				continue
			}
			st.Exec(h, r.id)     //nolint:errcheck
			past.Exec(h, r.hash) //nolint:errcheck
		}
		st.Close()
		past.Close()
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
