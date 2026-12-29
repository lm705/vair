package osutil

import (
	"sync"
	"time"
)

// AwakeTimer is a wait that only counts while the computer runs.
type AwakeTimer struct {
	mu   sync.Mutex
	over bool // fired or stopped
	stop chan struct{}
}

// awayGap is how late a tick may come before the computer counts as having been
// away: asleep, or a virtual machine held still by its host.
const awayGap = 3 * time.Second

// AfterAwake calls f once the computer has been running for d, in a goroutine of
// its own. When it has been away the wait begins again: whoever was to come
// within d was standing still too, and a time.AfterFunc is due the moment the
// computer is back.
func AfterAwake(d time.Duration, f func()) *AwakeTimer {
	t := &AwakeTimer{stop: make(chan struct{})}
	every := min(time.Second, max(d/5, time.Millisecond))
	go func() {
		tick := time.NewTicker(every)
		defer tick.Stop()
		w := awakeWait{limit: d, left: d, last: SinceBoot()}
		for {
			select {
			case <-t.stop:
				return
			case <-tick.C:
			}
			if w.over(SinceBoot()) {
				if t.Stop() {
					f()
				}
				return
			}
		}
	}()
	return t
}

// Stop ends the wait, and reports whether f will not be called for it.
func (t *AwakeTimer) Stop() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.over {
		return false
	}
	t.over = true
	close(t.stop)
	return true
}

// awakeWait is the arithmetic of it.
type awakeWait struct {
	limit, left time.Duration
	last        time.Duration // SinceBoot: on Linux the clock of time.Now stands still in a sleep
}

func (w *awakeWait) over(now time.Duration) bool {
	gap := now - w.last
	w.last = now
	if gap > awayGap {
		w.left = w.limit
		return false
	}
	w.left -= gap
	return w.left <= 0
}
