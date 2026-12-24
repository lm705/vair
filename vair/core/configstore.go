package core

import (
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"vair/internal/configdb"
	"vair/internal/osutil"
)

// configs.db (internal/configdb) and the rows in memory: what is written when,
// and what a row is there. Every read is served from memory
// (state.tabEntries); the file is read once, at a start.

// configStore is the open database, and the results on their way to it.
type configStore struct {
	*configdb.DB
	// tested are the configurations with a result not yet on disk, by tab:
	// written a batch at a time, since in the database's journal mode every
	// transaction is a flush of the disk and a test of a big tab gives 200k
	// results. The configurations themselves and not their numbers: a list that
	// was refreshed, moved or deduplicated between a result and its writing gives
	// the number to another one, and that one got the result.
	resMu   sync.Mutex
	tested  map[string]map[*ConfigEntry]bool
	unsaved bool // the last batch could not be written
}

var store *configStore

// openConfigStore opens data/configs.db. Under osutil.AppDir(), so the tests
// (TestMain in testsetup_test.go puts that in a temporary folder) never touch
// the real one.
func openConfigStore() (*configStore, error) {
	db, err := configdb.Open(osutil.DataPath("configs.db"))
	if err != nil {
		return nil, err
	}
	return &configStore{DB: db}, nil
}

// storeFailure is why there is no database in this session.
var storeFailure error

// readConfigStore opens the database at a start and reads every row there is.
//
// One that cannot be read — another program holds it, the disk fails — is left
// alone for the session: store stays nil, and nothing is written. The tabs would
// come up empty, and the first change to one would replace what the file has.
func readConfigStore() map[string][]configdb.Row {
	s, err := openConfigStore()
	var rows map[string][]configdb.Row
	if err == nil {
		if rows, err = s.Load(); err != nil {
			s.Close()
		}
	}
	if err != nil {
		storeFailure = err
		return nil
	}
	store = s
	go s.resultFlusher()
	return rows
}

// dbRow is a row as the database has it.
func dbRow(e *ConfigEntry) configdb.Row {
	d := e.snap()
	return configdb.Row{Index: d.Index, Raw: d.Raw, Name: d.Name, Host: d.Host, Port: d.Port,
		Network: d.Network, Security: d.Security, Protocol: d.Protocol,
		Ping: d.Delay, PingStatus: string(d.PingStatus), PingErr: d.PingErr,
		Speed: d.SpeedMBps, SpeedStatus: string(d.SpeedStatus), SpeedErr: d.SpeedErr, SpeedLive: d.SpeedLive, Src: d.Src}
}

func dbRows(entries []*ConfigEntry) configdb.Rows {
	return configdb.Rows{Len: len(entries), At: func(i int) configdb.Row { return dbRow(entries[i]) }}
}

// entryFromDB is a row of the database as a row of a tab.
func entryFromDB(r configdb.Row) *ConfigEntry {
	d := EntryData{Index: r.Index, Raw: r.Raw, Name: r.Name, Host: r.Host, Port: r.Port,
		Network: r.Network, Security: r.Security, Protocol: r.Protocol,
		Delay: r.Ping, PingStatus: Status(r.PingStatus), PingErr: r.PingErr,
		SpeedMBps: r.Speed, SpeedStatus: Status(r.SpeedStatus), SpeedErr: r.SpeedErr, SpeedLive: r.SpeedLive, Src: r.Src}
	// A test cut off by the end of the program is not one under way.
	if d.PingStatus == StatusTestingPing {
		d.PingStatus = StatusPending
	}
	if d.SpeedStatus == StatusTestingSpeed {
		d.SpeedStatus = StatusPending
	}
	return entryOf(d)
}

// loadTab reads a tab's rows.
func (s *configStore) loadTab(tabID string) ([]*ConfigEntry, error) {
	rows, err := s.Tab(tabID)
	if err != nil {
		return nil, err
	}
	return entriesFromDB(rows), nil
}

func entriesFromDB(rows []configdb.Row) []*ConfigEntry {
	out := make([]*ConfigEntry, len(rows))
	for i, r := range rows {
		out[i] = entryFromDB(r)
	}
	return out
}

// writeEntries puts the given rows in place of a tab's, all or nothing.
func (s *configStore) writeEntries(tabID string, entries []*ConfigEntry) error {
	return s.WriteTab(tabID, func() (configdb.Rows, bool) { return dbRows(entries), true }, true, nil)
}

// dbPersist writes a tab to configs.db as it is in memory.
//
// A tab of the user's own configurations is written in one transaction: they
// exist nowhere else, and the write in parts — the old rows deleted, the new
// ones committed thirty thousand at a time — left such a tab empty or half
// written when the program was killed in between. A tab with a source keeps
// the write in parts; it is fetched again, and a huge list writes faster so.
func dbPersist(tabID string) {
	s := store
	if s == nil {
		return
	}
	if err := s.WriteTab(tabID, rowsNow(tabID), !tabHasSource(tabID), nil); err != nil {
		vlog("warning", "the configurations of a tab could not be saved: %v", err)
	}
}

// rowsNow gives WriteTab the tab's rows as they are when its turn comes, not
// when it was asked for: a write that waited behind another put back what had
// changed meanwhile.
func rowsNow(tabID string) func() (configdb.Rows, bool) {
	return func() (configdb.Rows, bool) {
		state.mu.RLock()
		defer state.mu.RUnlock()
		store.dropQueued(tabID) // the rows carry their results
		return dbRows(slices.Clone(state.tabEntries[tabID])), tabLocked(tabID) != nil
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

// deleteGoneTabs removes the rows of every tab there no longer is.
func (s *configStore) deleteGoneTabs() {
	ids, err := s.TabIDs()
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
		if err := s.DeleteTab(id); err != nil {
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

// dropQueued forgets the results waiting for a tab whose rows are being written.
func (s *configStore) dropQueued(tabID string) {
	s.resMu.Lock()
	delete(s.tested, tabID)
	s.resMu.Unlock()
}

// flushResults writes the results waiting for it: what each configuration still
// in its tab shows now, to the row it has now. Safe to call with nothing pending
// (no-op) and with a nil store.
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
	var tested map[string]map[*ConfigEntry]bool
	err := s.WriteResults(func() map[string][]configdb.Row {
		s.resMu.Lock()
		tested = s.tested
		s.tested = nil
		s.resMu.Unlock()
		rows := map[string][]configdb.Row{}
		state.mu.RLock()
		defer state.mu.RUnlock()
		for tabID, es := range tested {
			for _, e := range state.tabEntries[tabID] {
				if es[e] {
					rows[tabID] = append(rows[tabID], dbRow(e))
				}
			}
		}
		return rows
	})
	s.resMu.Lock()
	first := err != nil && !s.unsaved
	s.unsaved = err != nil
	s.resMu.Unlock()
	if err == nil {
		return
	}
	// They wait for the next batch. Said once, not at every try.
	for tabID, es := range tested {
		for e := range es {
			s.queueResult(tabID, e)
		}
	}
	if first {
		vlog("warning", "test results could not be saved, trying again: %v", err)
	}
}

// resultFlusher periodically flushes buffered test results. Started once in
// production (not in tests). The ~400ms cadence bounds how stale a switched-to
// tab's results can be during a running test.
func (s *configStore) resultFlusher() {
	for range time.Tick(400 * time.Millisecond) {
		s.flushResults()
	}
}

// announceDBRecovery tells the user, once the program is up: in the log, and in
// a notification, since a window may not be open yet.
func announceDBRecovery() {
	settingsMu.RLock()
	ru := appSettings.Language == "ru"
	settingsMu.RUnlock()
	if store == nil && storeFailure != nil {
		vlog("error", "the configuration database could not be read, nothing is saved to it until the next start: %v", storeFailure)
		storeFailure = nil
		if ru {
			desktopNotify("Vair", "База конфигураций не читается, поэтому вкладки пусты. Файл не изменён. Конфигурации, добавленные сейчас, не сохранятся. Перезапустите Vair")
			return
		}
		desktopNotify("Vair", "The configuration database could not be read, so the tabs are empty. The file is unchanged. Configurations added now will not be saved. Restart Vair")
		return
	}
	if store == nil || store.Recovery == nil {
		return
	}
	r := store.Recovery
	store.Recovery = nil
	vlog("warning", "the configuration database was damaged: %d configuration(s) were recovered; the damaged file is kept as %s", r.Restored, r.Copy)
	name := filepath.Base(r.Copy)
	if ru {
		desktopNotify("Vair", fmt.Sprintf("База конфигураций была повреждена. Восстановлено конфигураций: %d. Повреждённый файл сохранён как %s в папке данных Vair", r.Restored, name))
		return
	}
	desktopNotify("Vair", fmt.Sprintf("The configuration database was damaged. Configurations recovered: %d. The damaged file is kept as %s in Vair's data folder", r.Restored, name))
}
