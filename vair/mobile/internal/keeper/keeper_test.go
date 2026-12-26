package keeper

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// fakeServer is a server that is there or not, and the connections to it.
type fakeServer struct {
	down   atomic.Bool
	slow   time.Duration // to answer
	opened atomic.Int32
	asked  atomic.Int32
	renews atomic.Int32
	left   atomic.Int32 // connections not closed
	now    atomic.Pointer[fakeConnection]
}

type fakeConnection struct {
	server *fakeServer
	pulse  *Pulse
	over   Signal
}

func (s *fakeServer) open(context.Context) (Connection, error) {
	s.opened.Add(1)
	s.left.Add(1)
	c := &fakeConnection{s, NewPulse(), NewSignal()}
	s.now.Store(c)
	return c, nil
}

func (c *fakeConnection) Ask(ctx context.Context) (int64, error) {
	c.server.asked.Add(1)
	wait := c.server.slow
	if c.server.down.Load() {
		wait = 10 * time.Second // as long as the engines wait
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-time.After(wait):
	}
	if c.server.down.Load() {
		return 0, ErrNoAnswer
	}
	return 50, nil
}

func (c *fakeConnection) Renew() error    { c.server.renews.Add(1); return nil }
func (c *fakeConnection) Traffic() *Pulse { return c.pulse }
func (c *fakeConnection) Over() Signal    { return c.over }
func (c *fakeConnection) Close()          { c.server.left.Add(-1) }

// kept runs f beside a keeper, in time that passes at once.
type kept struct {
	*Keeper
	t      *testing.T
	server *fakeServer
	net    atomic.Bool
	began  time.Time
	said   sync.Mutex
	states []string // "seconds state"
	holds  int
	minds  bool    // how fast the server is
	told   []int64 // how long it took
	leaves bool    // for a faster one, once
}

func keep(t *testing.T, f func(k *kept)) { keepWith(t, &fakeServer{}, f) }

func keepWith(t *testing.T, server *fakeServer, f func(k *kept)) {
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		real := sinceBoot
		sinceBoot = func() time.Duration { return time.Hour + time.Since(began) }
		defer func() { sinceBoot = real }()
		k := &kept{t: t, server: server, began: began}
		k.net.Store(true)
		k.Keeper = &Keeper{
			Open:   k.server.open,
			Hold:   func() error { k.holds++; return nil },
			Online: k.net.Load,
			Report: func(state string, _ int64, _ string) {
				k.said.Lock()
				defer k.said.Unlock()
				k.states = append(k.states, fmt.Sprintf("%d %s", int(time.Since(began).Seconds()), state))
			},
			Log:   func(string, string, ...interface{}) {},
			Moved: NewSignal(), Woken: NewSignal(),
			Minds: func() bool { return k.minds },
			Leave: func(_ context.Context, ms int64) bool {
				k.told = append(k.told, ms)
				leaves := k.leaves
				k.leaves = false
				return leaves
			},
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); k.Run(ctx) }()
		synctest.Wait()
		f(k)
		cancel()
		<-done
		if n := k.server.left.Load(); n != 0 {
			t.Errorf("%d connections left open", n)
		}
	})
}

// after lets the time pass and says what was reported since the last call.
func (k *kept) after(d time.Duration) string {
	time.Sleep(d)
	synctest.Wait()
	k.said.Lock()
	defer k.said.Unlock()
	out := strings.Join(k.states, ", ")
	k.states = nil
	return out
}

func (k *kept) want(got, want string) {
	k.t.Helper()
	if got != want {
		k.t.Errorf("reported %q, want %q", got, want)
	}
}

func (k *kept) at() int { return int(time.Since(k.began).Seconds()) }

func TestAnIdlePhoneIsLeftAlone(t *testing.T) {
	keep(t, func(k *kept) {
		k.want(k.after(24*time.Hour), "0 connecting, 0 connected")
		if n := k.server.asked.Load(); n != 1 {
			t.Errorf("the server was asked %d times in an idle day", n)
		}
	})
}

func TestTrafficThatIsAnsweredIsProofEnough(t *testing.T) {
	keep(t, func(k *kept) {
		k.after(time.Second)
		for range 1000 {
			p := k.server.now.Load().pulse
			p.Sent(1)
			time.Sleep(700 * time.Millisecond)
			p.Received(100)
			time.Sleep(time.Second)
		}
		if n := k.server.asked.Load(); n != 1 {
			t.Errorf("the server was asked %d times", n)
		}
	})
}

func TestADeadServerIsNoticedAndComesBack(t *testing.T) {
	keep(t, func(k *kept) {
		k.after(time.Minute)
		k.server.down.Store(true)
		k.want(k.after(time.Hour), "") // nothing to send: nothing to notice
		k.began = time.Now()
		k.server.now.Load().pulse.Sent(1)
		// 5 s of silence, two questions of 10 s with 2 s between them.
		from := k.at()
		got := k.after(26 * time.Second)
		if got != "" {
			t.Errorf("given up too early: %s", got)
		}
		got = k.after(2 * time.Second)
		if !strings.HasSuffix(got, " connecting") || k.server.opened.Load() != 2 {
			t.Errorf("%d s after the first byte: %q, %d connections", k.at()-from, got, k.server.opened.Load())
		}
		if got = k.after(9 * time.Second); !strings.HasSuffix(got, " silent") {
			t.Errorf("the new connection: %q", got)
		}
		k.after(time.Hour)
		if n := k.server.opened.Load(); n < 45 || n > 60 {
			t.Errorf("%d attempts in an hour, one in 70 s is wanted", n)
		}
		k.server.down.Store(false)
		if got = k.after(71 * time.Second); !strings.HasSuffix(got, " connected") {
			t.Errorf("the server is back: %q", got)
		}
	})
}

// The attempts are 5, 10, 20, 40 and 60 seconds apart, and the user's hand on
// the phone brings the next one at once.
func TestWakingBringsTheNextAttempt(t *testing.T) {
	server := &fakeServer{}
	server.down.Store(true)
	keepWith(t, server, func(k *kept) {
		k.want(k.after(100*time.Second), "0 connecting, 10 silent, 15 connecting, 25 silent, 35 connecting, 45 silent, 65 connecting, 75 silent")
		k.server.down.Store(false)
		k.Woken.Send()
		k.want(k.after(0), "100 connecting, 100 connected")
	})
}

func TestWakingAsksAServerNotHeardFrom(t *testing.T) {
	keep(t, func(k *kept) {
		k.after(30 * time.Second)
		k.Woken.Send()
		k.after(time.Second)
		if n := k.server.asked.Load(); n != 1 {
			t.Errorf("a server just seen to work was asked: %d", n)
		}
		k.after(time.Hour)
		k.server.down.Store(true)
		k.Woken.Send()
		if got := k.after(10 * time.Second); !strings.HasSuffix(got, " connecting") {
			t.Errorf("one failure is enough here: %q", got)
		}
	})
}

func TestAnotherNetwork(t *testing.T) {
	keep(t, func(k *kept) {
		k.after(10 * time.Second)
		k.Moved.Send()
		k.want(k.after(0), "10 connecting, 10 connected")
		if k.server.renews.Load() != 1 || k.server.opened.Load() != 1 {
			t.Errorf("%d renewals, %d connections", k.server.renews.Load(), k.server.opened.Load())
		}

		k.net.Store(false)
		k.Moved.Send()
		k.want(k.after(time.Hour), "10 offline")
		asked := k.server.asked.Load()
		k.server.now.Load().pulse.Sent(1) // an app tries
		k.want(k.after(time.Hour), "")
		if k.server.asked.Load() != asked {
			t.Error("asked with no network")
		}
		k.net.Store(true)
		k.Moved.Send()
		k.want(k.after(0), "7210 connecting, 7210 connected")
		if n := k.server.opened.Load(); n != 1 {
			t.Errorf("%d connections", n)
		}
	})
}

// A question of the network that is gone says nothing about the new one.
func TestAnotherNetworkDuringAnAttempt(t *testing.T) {
	server := &fakeServer{}
	server.down.Store(true)
	keepWith(t, server, func(k *kept) {
		k.after(4 * time.Second)
		k.server.down.Store(false)
		k.Moved.Send()
		if got := k.after(0); !strings.HasSuffix(got, "4 connecting, 4 connected") {
			t.Errorf("%q", got)
		}
	})
}

func TestNoNetworkAtTheStart(t *testing.T) {
	keep(t, func(k *kept) {
		k.after(time.Second)
		k.net.Store(false)
		k.Moved.Send()
		k.after(time.Second)
		k.server.down.Store(true)
		k.net.Store(true)
		k.Moved.Send()
		k.after(11 * time.Second) // given up, waiting to try again
		k.net.Store(false)
		k.Moved.Send()
		k.said.Lock()
		k.states = nil
		k.said.Unlock()
		opened := k.server.opened.Load()
		if got := k.after(time.Hour); !strings.HasSuffix(got, "offline") || k.server.opened.Load() > opened+1 {
			t.Errorf("%q, %d attempts with no network", got, k.server.opened.Load()-opened)
		}
		if k.holds < 2 {
			t.Error("the tunnel was not held before each attempt")
		}
	})
}

// Something that sends and is never answered is asked about less and less, and
// again at once after an answer.
func TestAnAppNobodyAnswers(t *testing.T) {
	keep(t, func(k *kept) {
		k.after(time.Second)
		p := k.server.now.Load().pulse
		for range 3600 {
			p.Sent(1)
			time.Sleep(time.Second)
		}
		if n := k.server.asked.Load(); n < 25 || n > 40 {
			t.Errorf("asked %d times in an hour", n)
		}
		p.Sent(1)
		p.Received(1)
		time.Sleep(10 * time.Second)
		before := k.server.asked.Load()
		p.Sent(1)
		time.Sleep(6 * time.Second)
		if k.server.asked.Load() != before+1 {
			t.Error("the pause between the questions did not go back")
		}
	})
}

func TestWhatCannotStartIsTriedAgain(t *testing.T) {
	keep(t, func(k *kept) {
		k.after(time.Second)
		k.server.down.Store(true)
		k.Open = func(context.Context) (Connection, error) { return nil, errors.New("no such engine") }
		k.server.now.Load().pulse.Sent(1)
		got := k.after(time.Hour)
		if !strings.Contains(got, "failed") || strings.Contains(got, "silent") {
			t.Errorf("%q", got[:min(len(got), 200)])
		}
	})
}

func TestThePulse(t *testing.T) {
	p := NewPulse()
	if p.silence() != 0 {
		t.Error("silence before anything was sent")
	}
	p.Sent(1)
	p.Sent(1)
	if len(p.asked) != 1 || p.silence() == 0 {
		t.Error("what was sent did not show")
	}
	p.Received(0)
	if p.silence() == 0 {
		t.Error("no bytes are not an answer")
	}
	p.Received(5)
	if p.silence() != 0 || p.age() > time.Second || p.Heard.Load() != 5 {
		t.Error("the answer did not show")
	}
}

// When it matters how fast the server is, it is asked now and then, but only
// while there is traffic, and the connection goes over when there is a faster one.
func TestASlowServerIsLeft(t *testing.T) {
	keep(t, func(k *kept) {
		k.minds = true
		k.want(k.after(24*time.Hour), "0 connecting, 0 connected")
		if len(k.told) != 0 || k.server.asked.Load() != 1 {
			t.Errorf("an idle phone asked %d times", k.server.asked.Load())
		}
		for range 5 * 60 { // of busy apps
			p := k.server.now.Load().pulse
			p.Sent(10)
			p.Received(10)
			k.after(time.Second)
		}
		if n := len(k.told); n < 4 || n > 5 {
			t.Errorf("measured %d times in five minutes", n)
		}
		k.leaves = true
		k.states = nil
		p := k.server.now.Load().pulse
		p.Sent(10)
		p.Received(10)
		at := k.at()
		k.want(k.after(2*time.Minute), fmt.Sprintf("%d connected, %d connecting, %d connected", at+5, at+5, at+5))
		if n := k.server.opened.Load(); n != 2 {
			t.Errorf("%d connections in all", n)
		}
	})
}

// The user wants another server: the connection goes over at once, also while the
// old one is being asked, and a wish about a connection that is gone moves nothing.
func TestTheUserWantsAnotherServer(t *testing.T) {
	keep(t, func(k *kept) {
		k.want(k.after(time.Hour), "0 connecting, 0 connected")
		first := k.server.now.Load()
		first.over.Send()
		k.want(k.after(time.Second), "3600 connecting, 3600 connected")
		first.over.Send()
		k.want(k.after(time.Hour), "")

		k.server.down.Store(true)
		at := k.at()
		k.server.now.Load().pulse.Sent(10)
		k.want(k.after(7*time.Second), "") // it is asked now, and would be for 20 seconds
		k.server.down.Store(false)
		k.server.now.Load().over.Send()
		k.want(k.after(time.Second), fmt.Sprintf("%d connecting, %d connected", at+7, at+7))
		if n := k.server.opened.Load(); n != 3 {
			t.Errorf("%d connections in all", n)
		}
	})
}
