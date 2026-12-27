package keeper

import (
	"sync/atomic"
	"time"

	"vair/internal/osutil"
)

// sinceBoot goes on while the phone sleeps. Go's own clock stands still then.
var sinceBoot = osutil.SinceBoot

// Pulse is what the traffic of the apps says about the server without a packet
// of ours: bytes that come back prove that it works, and bytes that leave into
// silence are the first sign that it does not. An idle phone is not asked
// anything, and no timer runs on it.
type Pulse struct {
	asked chan struct{} // something was sent, and nothing was waiting before it

	since  atomic.Int64 // when the oldest unanswered bytes left (sinceBoot), 0 for none
	proven atomic.Int64 // when an answer last came to something that waited for one

	Heard  atomic.Int64 // bytes received
	Left   atomic.Int64 // bytes sent
	Pushed atomic.Int64 // and of them over TCP
}

func NewPulse() *Pulse { return &Pulse{asked: make(chan struct{}, 1)} }

// Sent notes bytes an app has sent to the server, or with none that it wants to.
func (p *Pulse) Sent(n int64) {
	p.Left.Add(n)
	if p.since.Load() != 0 || !p.since.CompareAndSwap(0, int64(sinceBoot())) {
		return
	}
	select {
	case p.asked <- struct{}{}:
	default:
	}
}

// Received notes bytes that came back.
func (p *Pulse) Received(n int64) {
	if n <= 0 {
		return
	}
	p.Heard.Add(n)
	if p.since.Load() != 0 {
		p.answered()
	}
}

// answered forgets the unanswered bytes: the server has just been seen to work.
func (p *Pulse) answered() {
	p.proven.Store(int64(sinceBoot()))
	p.since.Store(0)
}

// silence is how long the oldest unanswered bytes have waited, 0 for none.
func (p *Pulse) silence() time.Duration {
	at := p.since.Load()
	if at == 0 {
		return 0
	}
	return max(sinceBoot()-time.Duration(at), 1)
}

// Fresh says whether the server was seen to work so lately that it need not be asked.
func (p *Pulse) Fresh() bool { return p.age() < fresh }

// age is how long ago the server was last seen to work, sleep included.
func (p *Pulse) age() time.Duration { return sinceBoot() - time.Duration(p.proven.Load()) }
