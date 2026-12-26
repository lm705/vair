package client

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"vair/mobile/internal/check"
	"vair/mobile/internal/engine"
	"vair/mobile/internal/fetch"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/server"
)

// Checking servers. Each is asked through an engine of its own, and the way to it
// is around the tunnel, as a connection's is: whoever watches the phone's network
// sees the addresses of all the servers checked. What is asked for goes through
// the server.

const (
	atOnce = 8 // servers measured at a time
	places = 4 // servers asked at a time where they come out and what opens from there

	// Choosing the fastest: how long the others are waited for after the first
	// answer, and how many are asked in one attempt to connect.
	grace    = time.Second
	perRound = 5 * atOnce
)

// Wanted is what a check is to find out besides the round trip.
type Wanted struct{ Speed, Exit, Services bool }

// What a check is at, one thing after another: a download at the same time would
// spoil the numbers of the others.
const (
	stepDelay = "delay"
	stepExit  = "exit"
	stepSpeed = "speed"
)

// progress is how far a check has come.
type progress struct {
	step string
	done atomic.Int64
	of   int
}

// Check asks the servers of a list, or the one with the key. It returns at once.
// While it runs another call for the same list does nothing.
func (c *Client) Check(list, key string, want Wanted) {
	c.mu.Lock()
	ctx := c.errands
	c.mu.Unlock()
	c.begin(ctx, list, key, want)
}

// begin is Check until ctx ends, and what it returns is closed when it is over.
func (c *Client) begin(ctx context.Context, list, key string, want Wanted) <-chan struct{} {
	over := make(chan struct{})
	servers := c.lists.Ranked(false, list)
	if key != "" {
		servers = slices.DeleteFunc(servers, func(s lists.Placed) bool { return s.Key != key })
		c.blame.Retry(key)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.busy[list]
	if w.testing != nil || len(servers) == 0 || ctx.Err() != nil {
		close(over)
		return over
	}
	ctx, cancel := context.WithCancel(ctx)
	w.testing, w.places = cancel, standing(c.sorted(list))
	c.busy[list] = w
	go func() {
		defer close(over)
		defer func() {
			cancel()
			c.mu.Lock()
			w := c.busy[list]
			w.testing, w.progress, w.places = nil, nil, nil
			c.busy[list] = w
			c.mu.Unlock()
			c.tell()
		}()
		c.check(ctx, list, servers, want)
		c.save(c.lists.Save(list))
	}()
	return over
}

// StopTest ends a check. What was found out stays.
func (c *Client) StopTest(list string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if stop := c.busy[list].testing; stop != nil {
		stop()
	}
}

// check finds out the round trip of the servers, and the rest of those that have
// answered.
func (c *Client) check(ctx context.Context, list string, servers []lists.Placed, want Wanted) {
	began := func(step string, of int) *progress {
		p := &progress{step: step, of: of}
		c.mu.Lock()
		w := c.busy[list]
		w.progress = p
		c.busy[list] = w
		c.mu.Unlock()
		c.tell()
		return p
	}
	var mu sync.Mutex
	var alive []lists.Placed
	c.measure(ctx, servers, began(stepDelay, len(servers)), func(s lists.Placed) {
		mu.Lock()
		alive = append(alive, s)
		mu.Unlock()
	})
	slices.SortFunc(alive, func(a, b lists.Placed) int { return cmp.Compare(a.Ms, b.Ms) })
	names := c.phone.Resolver()
	defer names.Close()
	if (want.Exit || want.Services) && len(alive) > 0 {
		c.each(ctx, places, alive, began(stepExit, len(alive)), func(s lists.Placed) {
			_ = c.through(ctx, names, s, func(through fetch.Dial) error {
				var all sync.WaitGroup
				if want.Exit {
					all.Go(func() {
						if e, err := check.AskExit(ctx, through); err == nil {
							c.lists.Note(s.List, s.Key, func(k *lists.Known) { k.Exit = &e })
						}
					})
				}
				if want.Services {
					all.Go(func() {
						if said := check.AskServices(ctx, through); ctx.Err() == nil {
							c.lists.Note(s.List, s.Key, func(k *lists.Known) { k.Services = said })
						}
					})
				}
				all.Wait()
				return nil
			})
		})
	}
	if want.Speed && len(alive) > 0 {
		c.each(ctx, 1, alive, began(stepSpeed, len(alive)), func(s lists.Placed) {
			_ = c.through(ctx, names, s, func(through fetch.Dial) error {
				speed, err := check.Speed(ctx, through)
				if err != nil {
					// Only that the last one is no more true: the server has answered.
					c.phone.Log("info", "the speed of a server is not known: %s", phone.Nameless(err.Error()))
				}
				if ctx.Err() == nil {
					c.lists.Note(s.List, s.Key, func(k *lists.Known) { k.Speed = speed })
				}
				return nil
			})
		})
	}
}

// each does something with servers, some at a time, until ctx ends.
func (c *Client) each(ctx context.Context, some int, servers []lists.Placed, p *progress, f func(lists.Placed)) {
	next := make(chan lists.Placed)
	var all sync.WaitGroup
	for range min(some, len(servers)) {
		all.Go(func() {
			for s := range next {
				f(s)
				if p != nil {
					p.done.Add(1)
				}
				c.tell()
			}
		})
	}
	for _, s := range servers {
		select {
		case next <- s:
			continue
		case <-ctx.Done():
		}
		break
	}
	close(next)
	all.Wait()
}

// measure finds out the round trip of servers, atOnce at a time, notes the results
// and hands the answers to answered as they come.
func (c *Client) measure(ctx context.Context, servers []lists.Placed, p *progress, answered func(lists.Placed)) {
	names := c.phone.Resolver()
	defer names.Close()
	c.each(ctx, atOnce, servers, p, func(s lists.Placed) {
		var ms int64
		err := c.through(ctx, names, s, func(through fetch.Dial) (err error) {
			ms, err = check.Delay(ctx, through)
			return err
		})
		// Cut short, or without a network, it says nothing of the server.
		if ctx.Err() != nil || err == errInUse || err != nil && !c.phone.Online() {
			return
		}
		problem := ""
		if err != nil {
			problem = err.Error()
		}
		c.lists.Measured(s.List, s.Key, ms, problem, time.Now())
		if err == nil {
			s.Ms = ms
			answered(s)
		}
	})
}

// errInUse is a server that is not tested, since it is being connected to.
var errInUse = errors.New("in use")

// through has a server carry what f asks. The one that the phone is connected to
// is asked over the connection: to a WireGuard server two of us with one key are
// the same phone, and it would answer the one that came last.
func (c *Client) through(ctx context.Context, names *phone.Resolver, s lists.Placed, f func(fetch.Dial) error) error {
	if used := c.opened.Load(); used != nil && used.to.Load().Key == s.Key {
		if c.up.Load() == nil {
			return errInUse
		}
		err := f(used.Dial)
		if err != nil && c.opened.Load() != used {
			return errInUse // it was closed under the question
		}
		return err
	}
	if c.blame.Out(s.Key) {
		return errStopsVair
	}
	n, err := server.Parse(s.Link)
	if err != nil {
		return err
	}
	if err := server.Resolve(ctx, names, n); err != nil {
		return err
	}
	defer c.blame.Test(s.Key)()
	return engine.Probe(c.phone, n, engine.Wish{Settings: c.set.Load().Full()}, f)
}
