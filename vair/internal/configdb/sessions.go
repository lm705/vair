package configdb

import "context"

// The table the log of sessions lives in. Six small columns and no index: a
// hundred rows are read whole, once, at the first look.
const sessionsSchema = `
CREATE TABLE IF NOT EXISTS sessions (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	started_at INTEGER NOT NULL,
	seconds    INTEGER NOT NULL,
	name       TEXT    NOT NULL,
	mode       TEXT    NOT NULL,
	reason     TEXT    NOT NULL,
	up         INTEGER NOT NULL DEFAULT 0,
	down       INTEGER NOT NULL DEFAULT 0
);
`

// Session is one connection that has ended.
type Session struct {
	StartedAt          int64 // unix seconds
	Seconds            int
	Name, Mode, Reason string
	Up, Down           int64 // bytes
}

// AddSession writes one down and drops the oldest over keep.
func (d *DB) AddSession(s Session, keep int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.db.Exec(
		`INSERT INTO sessions (started_at, seconds, name, mode, reason, up, down) VALUES (?,?,?,?,?,?,?)`,
		s.StartedAt, s.Seconds, s.Name, s.Mode, s.Reason, s.Up, s.Down); err != nil {
		return
	}
	// Trim by id, which is insertion order: the log is a tail, not an archive.
	d.db.Exec(`DELETE FROM sessions WHERE id <= (SELECT MAX(id) - ? FROM sessions)`, keep) //nolint:errcheck
}

// Sessions reads the log, oldest first.
func (d *DB) Sessions() []Session {
	rows, err := d.db.Query(`SELECT started_at, seconds, name, mode, reason, up, down FROM sessions ORDER BY id`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		var s Session
		if err := rows.Scan(&s.StartedAt, &s.Seconds, &s.Name, &s.Mode, &s.Reason, &s.Up, &s.Down); err != nil {
			continue
		}
		out = append(out, s)
	}
	return out
}

// ClearSessions empties the table — and the file: with secure_delete on, the
// pages the rows were on are overwritten as they are freed. Otherwise a cleared
// record of when you were connected, and to what, stayed readable in the
// database file until something happened to reuse the space.
func (d *DB) ClearSessions() {
	d.mu.Lock()
	defer d.mu.Unlock()
	ctx := context.Background()
	conn, err := d.db.Conn(ctx)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.ExecContext(ctx, `PRAGMA secure_delete = ON`)   //nolint:errcheck
	conn.ExecContext(ctx, `DELETE FROM sessions`)        //nolint:errcheck
	conn.ExecContext(ctx, `PRAGMA secure_delete = FAST`) //nolint:errcheck
}
