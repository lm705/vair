package logbuf

import (
	"bufio"
	"os"
	"time"
)

// ─────────────────────── optional file sink ──────────────────────
//
// OFF by default, and deliberately so: the engines' access lines record WHICH
// HOSTS were visited, so a log on disk is a browsing record that doesn't exist
// otherwise. It's a debugging aid the user opts into (Settings → System), not
// something we do behind their back.
//
// Cost when enabled: writes go through a bufio.Writer flushed on a ticker, so
// even the worst case (the rate limit caps kept lines at ~800/s ≈ 120 KB/s)
// lands as a handful of sequential writes per second. The file is capped and
// rotated, so it can never grow without bound.
const (
	fileMax   = 5 << 20 // rotate at 5 MiB
	fileFlush = 2 * time.Second
)

// writeFileLocked appends one line to the file sink. Caller holds l.mu.
func (l *Store) writeFileLocked(ln Line) {
	if l.fw == nil {
		return
	}
	s := time.UnixMilli(ln.T).Format("2006-01-02 15:04:05.000") + " [" + ln.Lvl + "] " + ln.Src + ": " + ln.Msg + "\n"
	n, err := l.fw.WriteString(s)
	if err != nil {
		return
	}
	l.fBytes += int64(n)
	if l.fBytes >= fileMax {
		l.rotateLocked()
	}
}

// rotateLocked keeps ONE previous file (vair.log.1), so the sink costs at most
// ~10 MiB on disk regardless of how long it runs. That limit is a promise, the
// previous file is not: when it cannot be set aside (on Windows, another program
// has one of the two open) the log starts over in place.
func (l *Store) rotateLocked() {
	if l.file == nil {
		return
	}
	l.fw.Flush()   //nolint:errcheck
	l.file.Close() //nolint:errcheck
	l.fw, l.file = nil, nil
	os.Remove(l.fPath + ".1") //nolint:errcheck
	if os.Rename(l.fPath, l.fPath+".1") != nil {
		os.Truncate(l.fPath, 0) //nolint:errcheck
	}
	l.openFileLocked(l.fPath)
}

// openFileLocked starts (or restarts) the sink. Caller holds l.mu.
func (l *Store) openFileLocked(path string) {
	l.fPath = path
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	os.Chmod(path, 0o600) //nolint:errcheck // one made by an earlier version was readable by everyone
	st, _ := f.Stat()
	l.file, l.fw = f, bufio.NewWriterSize(f, 32<<10)
	if st != nil {
		l.fBytes = st.Size()
	}
}

// StartFile writes the lines to path from here on and reports whether it has
// just begun: false when it was writing already or the file cannot be opened.
func (l *Store) StartFile(path string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fw != nil {
		return false
	}
	l.openFileLocked(path)
	if l.fw == nil {
		return false
	}
	l.endTickerLocked()
	l.stop = make(chan struct{})
	go l.flushTicker(l.stop)
	return true
}

// StopFile writes out what is buffered and closes the file, leaving it in place.
func (l *Store) StopFile() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.endTickerLocked()
	if l.fw == nil {
		return
	}
	l.fw.Flush()   //nolint:errcheck
	l.file.Close() //nolint:errcheck
	l.fw, l.file = nil, nil
}

// RemoveFile stops writing and deletes the file at path with its previous one.
func (l *Store) RemoveFile(path string) {
	l.StopFile()
	os.Remove(path)        //nolint:errcheck
	os.Remove(path + ".1") //nolint:errcheck
}

// FlushFile puts the last seconds on disk, for a reader of the file.
func (l *Store) FlushFile() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fw != nil {
		l.fw.Flush() //nolint:errcheck
	}
}

func (l *Store) endTickerLocked() {
	if l.stop != nil {
		close(l.stop)
		l.stop = nil
	}
}

// flushTicker pushes the buffer to disk periodically until stop is closed. A
// full disk or a file that could not be reopened after a rotation costs the
// lines of that moment, not the rest of the log.
func (l *Store) flushTicker(stop chan struct{}) {
	t := time.NewTicker(fileFlush)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		l.mu.Lock()
		switch {
		case l.stop != stop: // turned off while this waited for the lock
		case l.fw == nil:
			l.openFileLocked(l.fPath)
		case l.fw.Flush() != nil:
			l.fw.Reset(l.file)
		}
		l.mu.Unlock()
	}
}
