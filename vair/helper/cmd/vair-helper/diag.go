package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"strings"
	"sync"
)

// The service's side of the diagnostics report (api.OpDiagnostics): the end
// of its own log, which the app cannot read — on Windows it is in a folder for
// SYSTEM and administrators only, on Linux in the journal.
//
// The log is the whole machine's: on a shared computer it records other
// people connecting, holding a block, being taken over from. A report is the
// caller's to send, so a line naming any other account is left out. The
// caller's own account is written ‹you›: on Windows it is DOMAIN\name, and for
// a local account the domain is the computer's name, which the report does not
// collect.

// diagLogLines is how many lines of the log a report gets.
const diagLogLines = 300

// diagLogBytes is how much of the end of each log file is read.
const diagLogBytes = 192 << 10

// diagLog picks the lines a report may carry, the last diagLogLines of them.
// ids names the accounts a line mentions; caller is the one asking; you
// rewrites a line of the caller's.
func diagLog(lines []string, ids func(string) []string, caller string, you func(string) string) (out []string, leftOut int) {
	for _, ln := range lines {
		named := ids(ln)
		other := false
		for _, id := range named {
			if id != caller {
				other = true
				break
			}
		}
		if other {
			leftOut++
			continue
		}
		if len(named) > 0 && you != nil {
			ln = you(ln)
		}
		out = append(out, ln)
	}
	if len(out) > diagLogLines {
		out = out[len(out)-diagLogLines:]
	}
	return out, leftOut
}

// readLogTail is the last lines of the files, read in the order given: the
// set-aside log first, then the current one. A file that does not exist is
// skipped; the first line of a file read from the middle is dropped, since it
// starts partway.
func readLogTail(paths ...string) ([]string, error) {
	var out []string
	var firstErr error
	read := 0
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			if !os.IsNotExist(err) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			continue
		}
		cut := st.Size() > diagLogBytes
		if cut {
			f.Seek(st.Size()-diagLogBytes, io.SeekStart) //nolint:errcheck
		}
		sc := bufio.NewScanner(io.LimitReader(f, diagLogBytes))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		first := true
		for sc.Scan() {
			if first && cut {
				first = false
				continue
			}
			first = false
			out = append(out, strings.TrimRight(sc.Text(), "\r"))
		}
		f.Close()
		read++
	}
	if read == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// logRing keeps the last lines written to the log, for a helper whose log is
// not a file it can read back (the Linux one writes to the journal).
type logRing struct {
	mu      sync.Mutex
	lines   []string
	partial []byte
}

const logRingLines = 1000

func (r *logRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	buf := append(r.partial, p...)
	for {
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			break
		}
		r.lines = append(r.lines, string(buf[:i]))
		buf = buf[i+1:]
	}
	r.partial = append([]byte(nil), buf...)
	if over := len(r.lines) - logRingLines; over > 0 {
		r.lines = append([]string(nil), r.lines[over:]...)
	}
	return len(p), nil
}

func (r *logRing) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}
