package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"vair/mobile/internal/engine"
	"vair/mobile/internal/fetch"
	"vair/mobile/internal/keeper"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/server"
)

var (
	errNothingChosen = errors.New("no server is chosen")
	errNoneAnswers   = errors.New("none of the servers answers")
	errStopsVair     = errors.New("Vair crashed more than once while it used this server")
)

// namesKept is how long the names of the sites are kept after a connection. An app
// that still has their addresses may be back before that.
const namesKept = 5 * time.Minute

// Connect keeps the phone connected to what is chosen until Disconnect. It
// returns at once; App.State tells how it goes. A connection of before is left.
//
// The tunnel is put up before anything else, so from here on nothing leaves the
// phone around it, whatever happens to the server. The app lets the traffic go
// by closing the tunnel, when the user says so.
func (c *Client) Connect() {
	c.turn.Lock()
	defer c.turn.Unlock()
	c.disconnect()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.startAnew()
	c.forget.Stop()
	c.tally = tally{}
	wish := c.wishNow()
	tun := wish.Tunnel()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.stop, c.done = cancel, done
	k := &keeper.Keeper{
		Open:   c.open,
		Hold:   func() error { _, err := c.phone.OpenTun(tun); return err },
		Online: c.phone.Online,
		Report: c.report,
		Log: func(level, format string, args ...any) {
			c.phone.Log(level, "%s", phone.Nameless(fmt.Sprintf(format, args...)))
		},
		Moved: c.moved,
		Woken: c.woken,
		Minds: c.minds,
		Leave: c.leave,
	}
	c.leaving, c.passed = leaving{}, nil
	go func() {
		defer close(done)
		defer cancel()
		k.Run(ctx)
	}()
}

// Disconnect ends the connection and returns when nothing of it is left: the
// app hears no more of it. The tunnel's descriptor is the app's to close.
func (c *Client) Disconnect() {
	c.turn.Lock()
	defer c.turn.Unlock()
	c.disconnect()
}

func (c *Client) disconnect() {
	c.mu.Lock()
	stop, done := c.stop, c.done
	c.mu.Unlock()
	if stop == nil {
		return
	}
	stop()
	<-done
	c.clock.Stop()
	c.mu.Lock()
	c.stop = nil
	c.tally = tally{}
	c.wish.Store(nil)
	c.server.Store(nil)
	c.told.Store(nil)
	c.forget.Reset(namesKept)
	c.startAnew()
	c.mu.Unlock()
}

// startAnew ends the downloads and the tests there are. Caller holds c.mu.
func (c *Client) startAnew() {
	c.endErrands()
	c.errands, c.endErrands = context.WithCancel(context.Background())
}

// wanted says whether the user wants to be connected, which is not whether the
// phone is.
func (c *Client) wanted() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stop != nil
}

// session is the connection as the keeper has it: the engines, and what the user
// wants of them.
type session struct {
	*engine.Running
	client *Client
	blamed string                       // the server's key, which stays while the user edits it
	to     atomic.Pointer[lists.Placed] // the user may give it another name
	over   keeper.Signal                // the user wants next in its place
	next   atomic.Pointer[lists.Placed]
}

func (c *Client) session(r *engine.Running, to lists.Placed) *session {
	s := &session{Running: r, client: c, blamed: to.Key, over: keeper.NewSignal()}
	s.to.Store(&to)
	return s
}

func (s *session) Over() keeper.Signal { return s.over }

// Close is the keeper's thread's. What the user wants next is picked next, whatever
// the connection has ended of.
func (s *session) Close() {
	if next := s.next.Load(); next != nil {
		s.client.leaving.to = next
	}
	s.client.up.Store(nil)
	s.client.opened.Store(nil)
	s.client.mu.Lock()
	s.client.tally.add(s.Traffic())
	s.client.mu.Unlock()
	s.Running.Close()
	s.client.blame.End(s.blamed)
}

// open connects to what is chosen now: the user, or a subscription loaded
// meanwhile, may have changed it since the last attempt.
func (c *Client) open(ctx context.Context) (keeper.Connection, error) {
	s, err := c.pick(ctx)
	if err != nil {
		return nil, err
	}
	if c.blame.Out(s.Key) {
		return nil, errStopsVair
	}
	n, err := server.Parse(s.Link)
	if err != nil {
		return nil, err
	}
	names := c.phone.Resolver()
	defer names.Close()
	if err := server.Resolve(ctx, names, n); err != nil {
		return nil, err
	}
	c.blame.Begin(s.Key)
	r, err := engine.Start(c.phone, n, *c.wish.Load(), c.names)
	if err != nil {
		c.blame.End(s.Key)
		return nil, err
	}
	opened := c.session(r, s)
	c.opened.Store(opened)
	r.Watch(c.watching.Load())
	return opened, nil
}

// pick is the server to connect to, and its list. The fastest one is found by a
// test: what was measured yesterday, or before the server died, only says whom
// to ask first.
func (c *Client) pick(ctx context.Context) (lists.Placed, error) {
	chosen := c.lists.Chosen()
	found := c.leaving.to // a test has just been made
	c.leaving.to = nil
	c.server.Store(nil)
	var s lists.Placed
	var err error
	switch {
	case chosen.List == "":
		return s, errNothingChosen
	case chosen.Key != "":
		s = lists.Placed{Server: lists.Read(chosen.Link), List: chosen.List}
	case found != nil && slices.Contains(c.pool(chosen.List), found.List) && !c.lists.Hides(found.List, found.Key):
		s = *found
	default:
		bySpeed := c.set.Load().Auto.BySpeed
		if s, err = c.best(ctx, c.ranked(chosen.List, bySpeed), bySpeed); err != nil {
			return s, err
		}
	}
	c.server.Store(&s.Server)
	return s, nil
}

// report passes the state on to the app, with the server it is about.
func (c *Client) report(state string, ms int64, detail string) {
	name := ""
	if s := c.server.Load(); s != nil {
		name = s.Name
	}
	if state == keeper.Connected {
		used := c.opened.Load()
		through := fetch.Dial(used.Dial)
		again := c.up.Swap(&through) != nil
		c.blame.Proved(used.blamed)
		if ms > 0 { // the window shows one number of a server, in its list and in the panel
			to := used.to.Load()
			c.lists.Measured(to.List, to.Key, ms, "", time.Now())
			c.tell()
		}
		c.mu.Lock()
		if c.tally.since.IsZero() {
			c.tally.since = time.Now()
		}
		if !again {
			c.tally.exit, c.tally.leaks = nil, nil // of the server before
		}
		c.mu.Unlock()
		if !again {
			go c.leaveHidden() // it may have been hidden while it was being connected to
		}
		go func() { c.refreshDue(); c.refreshRules() }()
	} else {
		c.up.Store(nil)
	}
	c.note(state, ms, detail)
	c.app.State(state, name, ms, detail)
}
