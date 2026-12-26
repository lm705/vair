package client

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"vair/mobile/internal/lists"
)

// Auto: which server Connect picks when the user has chosen none, and when it is
// left for another one that works.

const (
	// A server found too slow this many times in a row is one to leave. The next
	// time one is looked for is no sooner than after a rest: looking takes an
	// engine for each server asked, and going over ends what the apps have open.
	slowTimes = 2
	slowRest  = 10 * time.Minute
)

// leaving is what is known of the connection being too slow. It is the keeper's
// thread alone that asks.
type leaving struct {
	slow   int
	looked time.Time
	to     *lists.Placed // found for the next pick
}

var (
	errNoOther        = errors.New("there is no other server to switch to")
	errNoOtherAnswers = errors.New("none of the other servers answers")
)

// pool are the lists Auto goes through when it is chosen in one of them.
func (c *Client) pool(list string) []string {
	var there []string
	for _, id := range c.set.Load().Auto.Lists {
		if _, ok := c.lists.Get(id); ok {
			there = append(there, id)
		}
	}
	if slices.Contains(there, list) {
		return there
	}
	return []string{list}
}

// ranked are the servers of a list, and of the ones Auto takes for one with it, the
// likeliest to be good first.
func (c *Client) ranked(list string, bySpeed bool) []lists.Placed {
	return c.lists.Ranked(bySpeed, c.pool(list)...)
}

// best is the one of the servers that is the best of those that answer now. They
// are asked in their order, a few at a time: when one of the few answers, the rest
// is not asked. The servers that did not answer go to the end of their list, so the
// next attempt begins with others.
func (c *Client) best(ctx context.Context, servers []lists.Placed, bySpeed bool) (lists.Placed, error) {
	if len(servers) == 0 {
		return lists.Placed{}, errNoServers
	}
	defer func() {
		saved := map[string]bool{}
		for _, s := range servers {
			if !saved[s.List] {
				saved[s.List] = true
				c.save(c.lists.Save(s.List))
			}
		}
	}()
	better := func(a, b lists.Placed) bool {
		if bySpeed && a.Speed != b.Speed {
			return a.Speed > b.Speed
		}
		return a.Ms < b.Ms
	}
	for some := range slices.Chunk(servers[:min(len(servers), perRound)], atOnce) {
		var mu sync.Mutex
		var best lists.Placed
		round, cancel := context.WithCancel(ctx)
		c.measure(round, some, nil, func(s lists.Placed) {
			mu.Lock()
			defer mu.Unlock()
			if best.Ms == 0 {
				time.AfterFunc(grace, cancel)
			}
			if best.Ms == 0 || better(s, best) {
				best = s
			}
		})
		cancel()
		if ctx.Err() != nil {
			return lists.Placed{}, ctx.Err()
		}
		if best.Ms > 0 {
			return best, nil
		}
	}
	return lists.Placed{}, errNoneAnswers
}

// minds says whether it matters how fast the server in use is.
func (c *Client) minds() bool { return c.set.Load().Auto.Slow > 0 && c.lists.Chosen().Key == "" }

// leave says whether the connection is to be made anew: its server is slower than
// the user allows, again and again, and there is one that is faster by a quarter.
func (c *Client) leave(ctx context.Context, ms int64) bool {
	l := &c.leaving
	used := c.opened.Load()
	if !c.minds() || used == nil || ms <= int64(c.set.Load().Auto.Slow) {
		l.slow = 0
		return false
	}
	if l.slow++; l.slow < slowTimes || time.Since(l.looked) < slowRest {
		return false
	}
	l.slow, l.looked = 0, time.Now()
	c.phone.Log("info", "the server answers in %d ms, looking for a faster one", ms)
	unwanted := c.passedOver()
	servers := slices.DeleteFunc(c.ranked(c.lists.Chosen().List, false), func(s lists.Placed) bool { return slices.Contains(unwanted, s.Key) })
	best, err := c.best(ctx, servers, false)
	if err != nil || best.Key == used.to.Load().Key || best.Ms*4 > ms*3 {
		c.phone.Log("info", "there is none for now")
		return false
	}
	l.to = &best
	return true
}

// leaveHidden goes over to another server when the one Auto has picked is hidden in
// its list now: the user has left it out, or put its source off.
func (c *Client) leaveHidden() {
	used := c.opened.Load()
	if used == nil {
		return
	}
	if to := used.to.Load(); c.lists.Hides(to.List, to.Key) && !c.usesAPick() {
		c.goOver("hidden in its list now")
	}
}

// usesAPick says whether the server in use is one that Auto may pick now.
func (c *Client) usesAPick() bool {
	used := c.opened.Load()
	return used != nil && slices.ContainsFunc(c.ranked(c.lists.Chosen().List, false), func(s lists.Placed) bool { return s.Key == used.to.Load().Key })
}

// goOver goes to another server after what the user has done to the lists. One
// chosen by hand stays.
func (c *Client) goOver(why string) {
	if c.lists.Chosen().Key != "" {
		return
	}
	c.phone.Log("info", "the server in use is %s", why)
	if err := c.SwitchServer(); err != nil {
		c.phone.Log("info", "it stays: %v", err)
	}
}

// passedOver are the servers the user has left with SwitchServer.
func (c *Client) passedOver() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.passed)
}

// SwitchServer leaves the server Auto has picked for the best of the others. The
// connection stays as it is until one of them has answered, and when none does. The
// servers left like this are gone back to when no other one is there or answers: or
// the two best ones would take turns, and the user would never see a third.
func (c *Client) SwitchServer() error {
	used, chosen := c.opened.Load(), c.lists.Chosen()
	if used == nil {
		return errNoConnection
	}
	if chosen.Key != "" {
		return nil // the user has just chosen one by hand
	}
	c.mu.Lock()
	ctx, passed := c.errands, slices.Clone(c.passed)
	c.mu.Unlock()
	now, bySpeed := used.to.Load().Key, c.set.Load().Auto.BySpeed
	var others, again []lists.Placed
	for _, s := range c.ranked(chosen.List, bySpeed) {
		switch {
		case s.Key == now:
		case slices.Contains(passed, s.Key):
			again = append(again, s)
		default:
			others = append(others, s)
		}
	}
	if len(others)+len(again) == 0 {
		return errNoOther
	}
	c.phone.Log("info", "looking for another server")
	best, err := c.best(ctx, others, bySpeed)
	if err != nil && len(again) > 0 && ctx.Err() == nil {
		passed = nil
		best, err = c.best(ctx, again, bySpeed)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case ctx.Err() != nil:
		return nil // the user has disconnected meanwhile, or chosen a server
	case c.opened.Load() != used:
		return nil // the server has died meanwhile, and another is picked already
	case err != nil:
		return errNoOtherAnswers
	}
	c.passed = append(passed, now)
	used.next.Store(&best)
	used.over.Send()
	return nil
}
