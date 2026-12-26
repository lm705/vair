// Package keeper keeps one server connected: it finds out when the server has
// died, and connects again. It knows nothing of the engines.
package keeper

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The states of a connection, as the app is told of them.
const (
	Connecting = "connecting"
	Connected  = "connected" // the server has answered
	Silent     = "silent"    // it does not; another try follows
	Failed     = "failed"    // there is no connection for another reason; another try follows
	Offline    = "offline"   // the phone has no network; the next one starts a try
)

const (
	// How long bytes may go unanswered before the server is asked, and the
	// least time between two questions like that. It grows while the answer is
	// that all is well: some apps send what nobody answers.
	silenceAllowed = 5 * time.Second
	firstRest      = 10 * time.Second
	lastRest       = 2 * time.Minute

	// Between two questions before the connection is given up.
	askAgain = 2 * time.Second

	// Between two attempts to connect.
	firstPause = 5 * time.Second
	lastPause  = time.Minute

	// The screen came on: a server seen to work this recently is not asked.
	fresh = time.Minute

	// Between two questions how fast a server in use is, when that matters.
	measureEvery = time.Minute
)

// Connection is a running one.
type Connection interface {
	// Ask has the server fetch a page and returns how long that took, in
	// milliseconds: 0 when it only shows that it works.
	Ask(ctx context.Context) (int64, error)
	// Renew drops what was opened on a network the phone has left.
	Renew() error
	Traffic() *Pulse
	// Over sends once the user wants another server, and there is one.
	Over() Signal
	Close()
}

// Keeper keeps one server connected for as long as Run runs.
type Keeper struct {
	// Open connects. Whether the server answers is asked afterwards.
	Open func(context.Context) (Connection, error)
	// Hold puts the tunnel up, or leaves it up.
	Hold   func() error
	Online func() bool
	Report func(state string, ms int64, detail string)
	Log    func(level, format string, args ...interface{})

	// Minds says whether it matters how fast the server is. It is asked then now
	// and then, though only while the apps have traffic, and Leave is told how
	// long the answer took. True is to connect anew.
	Minds func() bool
	Leave func(ctx context.Context, ms int64) bool

	Moved Signal // the phone is on another network, or on none
	Woken Signal // the user has taken the phone
}

// Signal says that something has happened, once however often it did.
type Signal chan struct{}

func NewSignal() Signal { return make(Signal, 1) }

func (c Signal) Send() {
	select {
	case c <- struct{}{}:
	default:
	}
}

func (k *Keeper) Run(ctx context.Context) {
	pause := firstPause
	for ctx.Err() == nil {
		// Before anything else, and before every attempt: from here on nothing
		// leaves the phone around the tunnel.
		err := k.Hold()
		if err == nil && !k.Online() && !k.wait(ctx, time.Second) {
			if ctx.Err() == nil {
				k.Report(Offline, 0, "")
				select {
				case <-ctx.Done():
				case <-k.Moved:
				}
			}
			continue
		}
		state := Failed
		if err == nil {
			var c Connection
			var ms int64
			var moved bool
			k.Report(Connecting, 0, "")
			c, ms, moved, err = k.connect(ctx)
			if moved || ctx.Err() != nil {
				if c != nil {
					c.Close()
				}
				continue
			}
			if err == nil {
				pause = firstPause
				k.Report(Connected, ms, "")
				err = k.watch(ctx, c)
				c.Close()
				switch {
				case err == errSlow:
					k.Log("info", "going over to a faster server")
				case err == errOver:
					k.Log("info", "going over to another server, as the user has asked")
				case err != nil:
					k.Log("warning", "the server stopped answering, connecting again: %v", err)
				}
				continue
			}
			if c != nil {
				state = Silent
				c.Close()
			}
		}
		k.Log("error", "%v; the next try is in %v", err, pause)
		k.Report(state, 0, reason(err))
		if k.wait(ctx, pause) {
			pause = firstPause
		} else {
			pause = min(pause*2, lastPause)
		}
	}
}

// wait passes the time until the next attempt. It ends early when the user
// takes the phone, and when the phone changes networks, which it reports.
func (k *Keeper) wait(ctx context.Context, d time.Duration) (moved bool) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	case <-k.Woken:
	case <-k.Moved:
		return true
	}
	return false
}

// during runs f and cuts it short when the phone changes networks: what it
// would say is about the network that is gone. So does over, if there is one: it is
// about a server that is left.
func (k *Keeper) during(ctx context.Context, over Signal, f func(context.Context)) (moved, left bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); f(ctx) }()
	select {
	case <-done:
	case <-k.Moved:
		moved = true
	case <-over:
		left = true
	}
	cancel()
	<-done
	return moved, left
}

// connect opens a connection and has the server prove that it works. One that
// does not is returned with the error.
func (k *Keeper) connect(ctx context.Context) (c Connection, ms int64, moved bool, err error) {
	moved, _ = k.during(ctx, nil, func(ctx context.Context) {
		if c, err = k.Open(ctx); err == nil {
			ms, err = c.Ask(ctx)
		}
	})
	if err == nil && c != nil {
		c.Traffic().answered()
	}
	return c, ms, moved, err
}

// watch returns when the connection is no more: with the reason when the server
// has died, and with nil when ctx has ended.
func (k *Keeper) watch(ctx context.Context, c Connection) error {
	p := c.Traffic()
	rest := firstRest
	last := time.Now()
	var ring <-chan time.Time
	for {
		asked := p.asked
		if ring != nil {
			asked = nil // the timer is set already, and traffic can set it no more often
		}
		// A failure proves little by itself: a tunnel in a lift loses a request
		// too. One is enough when there is another reason to doubt.
		tries := 2
		select {
		case <-ctx.Done():
			return nil
		case <-c.Over():
			return errOver
		case <-k.Moved:
			if !k.Online() {
				k.Report(Offline, 0, "")
				continue
			}
			k.Report(Connecting, 0, "")
			if err := c.Renew(); err != nil {
				return err
			}
			tries = 1
		case <-k.Woken:
			if p.age() < fresh || !k.Online() {
				continue
			}
			tries = 1
		case <-asked:
			ring = time.After(silenceAllowed)
			continue
		case <-ring:
			ring = nil
			quiet := p.silence()
			if quiet == 0 {
				rest = firstRest
				if !k.Minds() || time.Since(last) < measureEvery {
					continue
				}
			} else if more := max(silenceAllowed-quiet, rest-time.Since(last)); more > 0 {
				// No longer than this: an answer meanwhile ends the rest.
				ring = time.After(min(more, silenceAllowed))
				continue
			}
			if !k.Online() {
				continue
			}
			if quiet > 0 {
				rest = min(rest*2, lastRest)
			}
		}

		var ms int64
		var err error
		told, leave := false, false
		moved, left := k.during(ctx, c.Over(), func(ctx context.Context) {
			for try := 1; ; try++ {
				if ms, err = c.Ask(ctx); err == nil || try == tries || ctx.Err() != nil {
					if err == nil && ms > 0 && k.Minds() {
						p.answered()
						k.Report(Connected, ms, "")
						told = true
						leave = k.Leave(ctx, ms)
					}
					return
				}
				select {
				case <-ctx.Done():
				case <-time.After(askAgain):
				}
			}
		})
		last = time.Now()
		switch {
		case ctx.Err() != nil:
			return nil
		case left:
			return errOver
		case moved:
			k.Moved.Send() // for the select above
		case err != nil:
			return err
		case leave:
			return errSlow
		case !told:
			p.answered()
			k.Report(Connected, ms, "")
		}
	}
}

// ErrNoAnswer is a question nobody answered, with nothing more to say about it.
var ErrNoAnswer = errors.New("no answer")

var (
	errSlow = errors.New("there is a faster server")
	errOver = errors.New("the user wants another server")
)

// reason is an error in words for the window: none when there is nothing to say
// beyond the state itself.
func reason(err error) string {
	if err == nil || errors.Is(err, ErrNoAnswer) {
		return ""
	}
	return fmt.Sprint(err)
}
