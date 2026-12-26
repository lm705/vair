// Package crash keeps what the library said when it crashed. The system writes it
// into a log of its own, which the app, started again, may not read.
package crash

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"vair/mobile/internal/phone"
)

const (
	now  = "crash.txt"      // of this start; empty as long as all is well
	last = "crash-last.txt" // of the last one that crashed
)

// Keep has a crash written into a folder from here on. The one of the last start
// is put aside for Last, and crashed says that there was one.
func Keep(dir string) (crashed bool, err error) {
	file := filepath.Join(dir, now)
	if i, err := os.Stat(file); err == nil && i.Size() > 0 {
		crashed = true
		if err := os.Rename(file, filepath.Join(dir, last)); err != nil {
			return crashed, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return crashed, err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return crashed, err
	}
	defer f.Close() // the runtime has a descriptor of its own
	return crashed, debug.SetCrashOutput(f, debug.CrashOptions{})
}

const most = 6000 // bytes of a crash

// Last is the last crash and when it was, "" for none: what it said, without
// names and addresses, and where it was. Where is the library's own code, and is
// left as it is.
func Last(dir string) (string, time.Time) {
	file := filepath.Join(dir, last)
	i, err := os.Stat(file)
	if err != nil {
		return "", time.Time{}
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", time.Time{}
	}
	said, where, found := strings.Cut(string(b), "\ngoroutine ")
	text := phone.Nameless(said)
	if found {
		text += "\ngoroutine " + where
	}
	return strings.ToValidUTF8(text[:min(len(text), most)], ""), i.ModTime()
}
