package configdb

import (
	"database/sql"
	"fmt"

	"vair/internal/history"
	"vair/internal/link"
)

// migrateBodyHash takes the `body TEXT` column of an old database out, with its
// big index, and puts the compact `body_hash` in: migrateDedupKeys, which comes
// next, fills it. No row is touched.
func migrateBodyHash(db *sql.DB) {
	if !columnExists(db, "configs", "body") {
		return // a new database, or one that has been through this
	}
	if !columnExists(db, "configs", "body_hash") {
		if _, err := db.Exec(`ALTER TABLE configs ADD COLUMN body_hash INTEGER NOT NULL DEFAULT 0`); err != nil {
			Logf("warning", "configuration database: body_hash could not be added: %v", err)
			return
		}
	}
	db.Exec(`DROP INDEX IF EXISTS idx_configs_tab_body`) //nolint:errcheck
	if _, err := db.Exec(`ALTER TABLE configs DROP COLUMN body`); err != nil {
		Logf("info", "configuration database: rebuilt without the old column (%v)", err)
		rebuildWithoutBody(db)
	}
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
// user_version — only after a full pass: one that was cut short, or could not
// write, is made again at the next start.
//
// The measurement history is kept by the same hash (internal/history), so a server
// that gets another one takes a copy of its history along. A copy, because two
// links that used to be one server may now be two.
func migrateDedupKeys(db *sql.DB) {
	var ver int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil || ver >= dedupKeyVersion {
		return // not known: leave the data alone
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM configs`).Scan(&n); err == nil && n > 0 {
		Logf("info", "configuration database: new keys for %d configuration(s), once", n)
	}
	history.Migrate(db) // the copy below names every column
	for last, more := int64(0), true; more; {
		var err error
		if last, more, err = rehash(db, last, 5000); err != nil {
			Logf("warning", "configuration database: the keys could not all be renewed, the next start goes on: %v", err)
			return
		}
	}
	db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, dedupKeyVersion)) //nolint:errcheck
}

// rehash does the next n rows after the given id, in one transaction: a huge
// table does not build a giant one.
func rehash(db *sql.DB, after int64, n int) (last int64, more bool, err error) {
	type row struct {
		id, hash int64
		raw      string
	}
	rows, err := db.Query(`SELECT id, body_hash, raw FROM configs WHERE id > ? ORDER BY id LIMIT ?`, after, n)
	if err != nil {
		return after, false, err
	}
	defer rows.Close()
	batch := make([]row, 0, n)
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.hash, &r.raw); err != nil {
			return after, false, err
		}
		batch = append(batch, r)
	}
	if err := rows.Err(); err != nil || len(batch) == 0 {
		return after, false, err
	}
	rows.Close() // the one connection there is, wanted below
	tx, err := db.Begin()
	if err != nil {
		return after, false, err
	}
	defer tx.Rollback() //nolint:errcheck // nothing to undo once committed
	st, err := tx.Prepare(`UPDATE configs SET body_hash=? WHERE id=?`)
	if err != nil {
		return after, false, err
	}
	defer st.Close()
	past, err := tx.Prepare(history.CopySQL)
	if err != nil {
		return after, false, err
	}
	defer past.Close()
	for _, r := range batch {
		h := link.DedupHash(r.raw)
		if h == r.hash {
			continue
		}
		if _, err := st.Exec(h, r.id); err != nil {
			return after, false, err
		}
		if _, err := past.Exec(h, r.hash); err != nil {
			return after, false, err
		}
	}
	return batch[len(batch)-1].id, true, tx.Commit()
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
			tx.Rollback() //nolint:errcheck
			Logf("warning", "configuration database: %v", err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		Logf("warning", "configuration database: %v", err)
	}
}
