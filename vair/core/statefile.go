package core

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/osutil"
)

// stateFile is a JSON file Vair keeps its own state in: settings.json and
// tabs.json. It is read once, at a start, and written after every change.
//
// What must never happen is the state of a start that could not read the file
// going over it: every setting at its default, or a tab bar with SOURCES alone,
// written by the first change of anything. So a file that cannot be read is
// moved aside before anything is written, the copy taken at the last start that
// read it takes its place, and the user is told.
type stateFile struct {
	name string
	// saveMu puts saves in a line. Each one takes a snapshot and writes it; two
	// at once could finish in the other order and leave the older one on disk.
	// load holds it too: a save between its tries would put the values of a
	// start that has read nothing over the file.
	saveMu sync.Mutex
	// held: the file could not be read and could not be moved aside either —
	// another program has it open. Nothing is written over it until it moves.
	held atomic.Bool
	// found is what the last load found, for the notice after start.
	found stateFound
}

type stateFound int

const (
	stateMissing    stateFound = iota // no file: a first start
	stateRead                         // read
	stateFromBackup                   // not readable, the copy was
	stateLost                         // not readable, and no copy that is
)

var (
	settingsFile = &stateFile{name: "settings.json"}
	tabsFile     = &stateFile{name: "tabs.json"}
)

func (f *stateFile) path() string { return osutil.DataPath(f.name) }

var errEmptyFile = errors.New("the file is empty")

// load hands the file's contents to take, or those of the copy when the file
// cannot be read. take must change nothing when it returns an error.
//
// A few tries before giving up on the file: a start that overlaps the previous
// copy still saving on its way out can meet it half-replaced, and an antivirus
// can hold it for a moment.
func (f *stateFile) load(take func(data []byte) error) stateFound {
	f.saveMu.Lock()
	defer f.saveMu.Unlock()
	f.removeLeftovers()
	path := f.path()
	read := func(path string) ([]byte, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		body := trimBOM(data)
		if len(bytes.TrimSpace(body)) == 0 {
			return nil, errEmptyFile
		}
		return data, take(body)
	}
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		var data []byte
		if data, err = read(path); err == nil {
			f.keepBackup(data)
			f.found = stateRead
			return f.found
		}
		if os.IsNotExist(err) {
			// Unless it was moved aside at an earlier start whose save did not
			// go through, on a full disk for one: then the copy is what there is.
			if osutil.FileExists(path + ".broken") {
				break
			}
			f.found = stateMissing
			return f.found
		}
		time.Sleep(150 * time.Millisecond)
	}

	kept := "the unreadable file is kept as " + f.name + ".broken"
	if !f.setAside() {
		kept = "another program holds the file, and changes are not saved until it lets go"
	}
	if _, berr := read(path + ".bak"); berr == nil {
		f.found = stateFromBackup
		vlog("warning", "%s could not be read (%v) — restored from %s.bak, the copy taken at the last start that read it; %s", f.name, err, f.name, kept)
		return f.found
	}
	f.found = stateLost
	vlog("error", "%s could not be read (%v) and there is no usable copy; %s", f.name, err, kept)
	return f.found
}

// save writes what snapshot returns, taken once this save's turn has come.
func (f *stateFile) save(snapshot func() ([]byte, error)) {
	f.saveMu.Lock()
	defer f.saveMu.Unlock()
	if f.held.Load() && !f.setAside() {
		vlog("error", "%s was not saved: the file that could not be read is still held by another program", f.name)
		return
	}
	data, err := snapshot()
	if err == nil {
		os.MkdirAll(osutil.AppDir(), 0o755) //nolint:errcheck
		// 0600: the web interface's key, the proxy passwords, the source links
		// and the GitHub tokens are in these files. The Chmod is for the copy an
		// older version wrote, which a failed save leaves in place.
		err = osutil.WriteFileDurable(f.path(), data, 0o600)
		os.Chmod(f.path(), 0o600) //nolint:errcheck
	}
	if err != nil {
		vlog("error", "%s could not be saved: %v", f.name, err)
	}
}

// keepBackup keeps the copy equal to the last file read cleanly at a start.
// Written only when it differs, so an ordinary start costs one read and no
// write.
func (f *stateFile) keepBackup(data []byte) {
	bak := f.path() + ".bak"
	if old, err := os.ReadFile(bak); err == nil && bytes.Equal(old, data) {
		return
	}
	if err := osutil.WriteFileDurable(bak, data, 0o600); err != nil {
		vlog("warning", "%s.bak could not be written: %v", f.name, err)
	}
}

// setAside moves the file that could not be read out of the way of the next
// save, and says whether the way is free. One copy is kept; a later failure
// replaces it.
func (f *stateFile) setAside() bool {
	path := f.path()
	err := os.Rename(path, path+".broken") // replaces an older copy
	free := err == nil || os.IsNotExist(err)
	f.held.Store(!free)
	return free
}

// removeLeftovers removes the temporary files of saves that a crash cut off:
// they hold what the file itself does, and nothing else ever removes them. A
// recent one can belong to the previous copy of the program, still saving.
func (f *stateFile) removeLeftovers() {
	dir := filepath.Dir(f.path())
	files, _ := os.ReadDir(dir)
	for _, e := range files {
		n := e.Name()
		if n != f.name+".tmp" && !(strings.HasPrefix(n, "."+f.name) && strings.Contains(n, ".tmp-")) {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > time.Minute {
			os.Remove(filepath.Join(dir, n)) //nolint:errcheck
		}
	}
}

// announceStateRecovery tells the user of a file that could not be read at
// this start, as announceDBRecovery does of a damaged database.
func announceStateRecovery() {
	settingsMu.RLock()
	ru := appSettings.Language == "ru"
	settingsMu.RUnlock()
	for _, f := range []*stateFile{settingsFile, tabsFile} {
		if s := f.notice(ru); s != "" {
			desktopNotify("Vair", s)
		}
	}
}

func (f *stateFile) notice(ru bool) string {
	type pair struct{ en, ru string }
	var said pair
	switch {
	case f.found == stateFromBackup && f == settingsFile:
		said = pair{"The settings file could not be read. The settings come from the copy made at the last start.",
			"Файл настроек не читается. Настройки взяты из копии, сделанной при прошлом запуске."}
	case f.found == stateLost && f == settingsFile:
		said = pair{"The settings file could not be read, and there is no copy of it. Vair runs with the default settings.",
			"Файл настроек не читается, и копии нет. Vair работает с настройками по умолчанию."}
	case f.found == stateFromBackup:
		said = pair{"The tab list could not be read. The tabs come from the copy made at the last start.",
			"Список вкладок не читается. Вкладки взяты из копии, сделанной при прошлом запуске."}
	case f.found == stateLost:
		said = pair{"The tab list could not be read, and there is no copy of it. The configurations are kept, the tabs' names and sources are not.",
			"Список вкладок не читается, и копии нет. Конфигурации сохранились, названия и источники вкладок — нет."}
	default:
		return ""
	}
	tail := pair{fmt.Sprintf(" The unreadable file is kept as %s.broken in Vair's data folder.", f.name),
		fmt.Sprintf(" Нечитаемый файл сохранён как %s.broken в папке данных Vair.", f.name)}
	if f.held.Load() {
		tail = pair{fmt.Sprintf(" Another program holds %s: changes are not saved until it lets go of the file.", f.name),
			fmt.Sprintf(" Файл %s занят другой программой: пока он занят, изменения не сохраняются.", f.name)}
	}
	if ru {
		return said.ru + tail.ru
	}
	return said.en + tail.en
}
