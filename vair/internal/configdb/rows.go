package configdb

import (
	"vair/internal/history"
	"vair/internal/link"
)

// Row is a configuration as the database has it.
type Row struct {
	Index                       int
	Raw, Name, Host             string
	Port                        int
	Network, Security, Protocol string
	Ping                        int64 // ms, -1 for none
	PingStatus, PingErr         string
	Speed                       float64 // megabytes a second
	SpeedStatus, SpeedErr       string
	SpeedLive                   float64
	Src                         int64 // the tab's source it came from, 0 for none known
}

// Rows is a list of rows made one at a time: a tab may have a quarter of a
// million of them, and they are asked for as they are written.
type Rows struct {
	Len int
	At  func(i int) Row
}

// ── write ───────────────────────────────────────────────────────────────────

// WriteTab puts rows in place of a tab's. rows is asked once the write's turn
// has come, and says whether there is still a tab to write them for: a write
// that waited behind another would put back what had changed meanwhile.
//
// atomic: the old rows go and the new ones arrive together or not at all.
// Otherwise they go in parts, which is faster for a huge list, and a program
// killed in between leaves the tab empty or half written.
//
// progress, when given, is told how many are in, every thousand.
func (d *DB) WriteTab(tabID string, rows func() (Rows, bool), atomic bool, progress func(n int)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	list, ok := rows()
	if !ok {
		return nil
	}
	// In parts: committed every ~30k. One huge transaction leaves a big rollback
	// journal, and a kill in the middle of it a slow rollback at the next start.
	part := 30000
	if atomic {
		part = max(list.Len, 1)
	} else if _, err := d.db.Exec(`DELETE FROM configs WHERE tab_id = ?`, tabID); err != nil {
		return err
	}
	for from := 0; from < list.Len || (atomic && from == 0); from += part {
		if err := d.writePart(tabID, list, from, min(from+part, list.Len), atomic, progress); err != nil {
			return err
		}
	}
	return nil
}

// writePart writes the rows from..to in one transaction; clear takes the tab's
// old ones out in the same one.
//
// One prepared statement, a row at a time. Statements of many rows are the slow
// way with this driver: for every value it looks through all the others for the
// one of that number, and 900 rows a statement took twenty times as long.
func (d *DB) writePart(tabID string, list Rows, from, to int, clear bool, progress func(n int)) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // nothing to undo once committed
	if clear {
		if _, err := tx.Exec(`DELETE FROM configs WHERE tab_id = ?`, tabID); err != nil {
			return err
		}
	}
	st, err := tx.Prepare(`INSERT INTO configs
		(tab_id, idx, raw, body_hash, name, host, port, network, security, protocol,
		 ping, ping_status, ping_err, speed, speed_status, speed_err, speed_live, src)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	for i := from; i < to; i++ {
		r := list.At(i)
		if _, err := st.Exec(tabID, r.Index, r.Raw, link.DedupHash(r.Raw),
			r.Name, r.Host, r.Port, r.Network, r.Security, r.Protocol,
			r.Ping, r.PingStatus, r.PingErr,
			r.Speed, r.SpeedStatus, r.SpeedErr, r.SpeedLive, r.Src); err != nil {
			return err
		}
		if progress != nil && ((i+1)%1000 == 0 || i+1 == list.Len) {
			progress(i + 1)
		}
	}
	return tx.Commit()
}

// DeleteTab removes every row of a tab.
func (d *DB) DeleteTab(tabID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec(`DELETE FROM configs WHERE tab_id = ?`, tabID)
	return err
}

// DeleteRows removes the given rows of a tab, by index, without rewriting the
// ones that stay: what stays keeps its index, gaps and all. rows is asked once
// the write's turn has come: a write before it may have numbered the tab anew.
func (d *DB) DeleteRows(tabID string, rows func() []int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	idxs := rows()
	if len(idxs) == 0 {
		return nil
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // nothing to undo once committed
	st, err := tx.Prepare(`DELETE FROM configs WHERE tab_id=? AND idx=?`)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, i := range idxs {
		if _, err := st.Exec(tabID, i); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// WriteResults writes the test results of the given rows, by tab, in one
// transaction, and what the tests added to the measurement history after it.
// rows is asked once the write's turn has come.
func (d *DB) WriteResults(rows func() map[string][]Row) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	tabs := rows()
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // nothing to undo once committed
	st, err := tx.Prepare(`UPDATE configs SET ping=?, ping_status=?, ping_err=?,
		speed=?, speed_status=?, speed_err=?, speed_live=? WHERE tab_id=? AND idx=?`)
	if err != nil {
		return err
	}
	defer st.Close()
	for tabID, rs := range tabs {
		for _, r := range rs {
			if _, err := st.Exec(r.Ping, r.PingStatus, r.PingErr,
				r.Speed, r.SpeedStatus, r.SpeedErr, r.SpeedLive, tabID, r.Index); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	// A separate transaction: a failure to persist the history must never cost
	// the test results, which are what the user is looking at.
	if err := history.Flush(d.db); err != nil {
		Logf("warn", "measurement history: %v", err)
	}
	return nil
}

// ResetResults makes every row of a tab an untested one.
func (d *DB) ResetResults(tabID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec(`UPDATE configs SET ping=-1, ping_status='pending', ping_err='',
		speed=0, speed_status='pending', speed_err='', speed_live=0 WHERE tab_id=?`, tabID)
	return err
}

// Rename writes a configuration's new name, and its link, which carries it. old
// is the link it had: a row that has another one by now is not the one meant.
func (d *DB) Rename(tabID string, idx int, old, name, raw string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.db.Exec(`UPDATE configs SET name=?, raw=?, body_hash=? WHERE tab_id=? AND idx=? AND raw=?`,
		name, raw, link.DedupHash(raw), tabID, idx, old)
	return err
}

// ── read ────────────────────────────────────────────────────────────────────

// TabIDs are the tabs that have a row.
func (d *DB) TabIDs() ([]string, error) {
	rows, err := d.db.Query(`SELECT DISTINCT tab_id FROM configs`)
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

// Count is how many rows a tab has.
func (d *DB) Count(tabID string) (int, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM configs WHERE tab_id=?`, tabID).Scan(&n)
	return n, err
}

// Tab reads the rows of a tab in their order.
func (d *DB) Tab(tabID string) ([]Row, error) {
	tabs, err := d.read(` WHERE tab_id=?`, tabID)
	return tabs[tabID], err
}

// Load reads the rows of every tab: the one full read of the file there is, at a
// start, before anything else is asked of it.
//
// Damage in the middle of the file, which Open does not look for, shows here. It
// read as tabs with nothing in them, and the first change to one of those was
// written over what the file still had. It is dealt with as in Open instead.
func (d *DB) Load() (map[string][]Row, error) {
	tabs, err := d.read(``)
	if !isDamage(err) {
		return tabs, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.db.Close()
	if err := d.startAnew(); err != nil {
		return nil, err
	}
	return d.read(``)
}

// read reads rows by tab, in their order. A column that is NULL is an empty one:
// what a build of long ago left out must not cost a tab.
func (d *DB) read(where string, args ...interface{}) (map[string][]Row, error) {
	rows, err := d.db.Query(`SELECT tab_id, idx, raw, COALESCE(name,''), COALESCE(host,''), COALESCE(port,0),
		COALESCE(network,''), COALESCE(security,''), COALESCE(protocol,''), ping, ping_status, COALESCE(ping_err,''),
		speed, speed_status, COALESCE(speed_err,''), speed_live, src FROM configs`+where+` ORDER BY tab_id, idx`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tabs := map[string][]Row{}
	for rows.Next() {
		var tab string
		var r Row
		if err := rows.Scan(&tab, &r.Index, &r.Raw, &r.Name, &r.Host, &r.Port, &r.Network, &r.Security, &r.Protocol,
			&r.Ping, &r.PingStatus, &r.PingErr, &r.Speed, &r.SpeedStatus, &r.SpeedErr, &r.SpeedLive, &r.Src); err != nil {
			return nil, err
		}
		tabs[tab] = append(tabs[tab], r)
	}
	return tabs, rows.Err()
}
