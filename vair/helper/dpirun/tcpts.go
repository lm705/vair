package dpirun

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// TCP timestamps for the presets that fool the DPI with them.
//
// A "ts" fooling (zapret2's tcp_ts=, Flowseal's --dpi-desync-fooling=ts) moves
// the TCP timestamp of a fake packet back, so the server drops the fake while
// the DPI box between takes it in. With timestamps off — the Windows default —
// a fake has no timestamp to move: it reaches the server as it is and breaks
// the connection, even to a site that opens without the bypass. So while the
// engine runs a preset that needs them, the helper turns them on for the
// machine, and turns them off again when the engine stops, gives up, or moves
// to a preset that does not need them.
//
// Only what the helper itself turned on is turned off: a machine that had them
// on keeps them on. A marker file is written before the change, so a helper
// that died before putting it back does that at its next start.

// TCPTSMarker is the marker's name in the bundle store's directory.
const TCPTSMarker = "tcp-timestamps.restore"

type TCPTimestamps struct {
	mu      sync.Mutex
	marker  string
	changed bool // the helper turned them on and owes turning them off
	get     func() (bool, error)
	set     func(on bool) error
}

func NewTCPTimestamps(dir string) *TCPTimestamps {
	return NewTCPTimestampsWith(filepath.Join(dir, TCPTSMarker), tcpTimestampsOn, setTCPTimestamps)
}

// NewTCPTimestampsWith is a guard over another switch than the machine's — for
// tests, which must never touch the real one.
func NewTCPTimestampsWith(marker string, get func() (bool, error), set func(on bool) error) *TCPTimestamps {
	return &TCPTimestamps{marker: marker, get: get, set: set}
}

// Need fits the machine to the preset about to run: timestamps on when it uses
// them (turned on if they were off), and back as they were when it does not.
// An error means a preset that needs them would break connections, so the
// caller refuses the start.
func (t *TCPTimestamps) Need(want bool) error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !want {
		return t.restoreLocked()
	}
	if t.changed {
		return nil
	}
	on, err := t.get()
	if err != nil {
		return fmt.Errorf("this preset needs TCP timestamps, and their setting could not be read: %w", err)
	}
	if on {
		return nil
	}
	// The marker before the change: a crash between the two leaves a marker for
	// a change that did not happen, and turning off what is off is harmless.
	// The other order could leave them on with nothing to say so.
	if err := os.WriteFile(t.marker, []byte("off\n"), 0o644); err != nil {
		return fmt.Errorf("this preset needs TCP timestamps, and the helper could not record turning them on: %w", err)
	}
	if err := t.set(true); err != nil {
		os.Remove(t.marker) //nolint:errcheck
		return fmt.Errorf("this preset needs TCP timestamps, which could not be turned on: %w", err)
	}
	t.changed = true
	log.Print("TCP timestamps turned on: the DPI preset fools with them")
	return nil
}

// Restore turns off what need turned on. Safe to call at any time.
func (t *TCPTimestamps) Restore() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.restoreLocked(); err != nil {
		log.Printf("TCP timestamps could not be turned back off (%v); the next start of the helper tries again", err)
	}
}

func (t *TCPTimestamps) restoreLocked() error {
	if !t.changed {
		return nil
	}
	if err := t.set(false); err != nil {
		return err // the marker stays, so a later start puts it right
	}
	t.changed = false
	os.Remove(t.marker) //nolint:errcheck
	log.Print("TCP timestamps turned back off")
	return nil
}

// Recover puts back what a helper that never got to restore left on. Called at
// startup, before any engine runs.
func (t *TCPTimestamps) Recover() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := os.Stat(t.marker); errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := t.set(false); err != nil {
		log.Printf("TCP timestamps left on by an earlier run could not be turned off: %v", err)
		return
	}
	t.changed = false
	os.Remove(t.marker) //nolint:errcheck
	log.Print("TCP timestamps turned back off (an earlier run stopped without doing it)")
}

// Active reports whether the helper is holding timestamps on right now.
func (t *TCPTimestamps) Active() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.changed
}
