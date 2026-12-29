package core

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"vair/internal/link"
	"vair/internal/netprobe"
)

// The next server, looked for while the present one is still being asked.
//
// A server is left after failed checks in a row, and until then it may answer
// again. The time those checks take is enough to find another: from the first
// request that is not answered at once, the best of the others are started
// beside the connection that is up, a few at a time, and asked themselves. When
// the present server answers after all, they are stopped and nothing has
// changed. When it does not, the one that answered takes its place in the same
// connection: the same ports or the same tunnel, behind the same block, with
// nothing taken down on the way.
//
// Nothing runs in reserve while all is well.

const (
	// So many are asked at a time, and one more when none has answered for this
	// long: the best usually does, and then it is the only one started.
	standbyWidth = 3
	standbyStep  = 1500 * time.Millisecond

	// After a search that found nobody the next one waits, twice as long each
	// time and at most a minute (nobody). The server that is up is asked all the
	// while, and starts nothing.
	searchRest     = 2 * time.Second
	searchRestMost = time.Minute
)

// standbySearch is one search. The supervisor begins it and takes its result;
// the user's connect or disconnect ends it at once (beginAttempt).
type standbySearch struct {
	session uint64
	ctx     context.Context
	stop    func()

	// answered is closed when one has.
	answered chan struct{}

	mu sync.Mutex
	standbyResult
	at    time.Time // when found was
	ended bool      // nobody is asked any more
	given bool      // the supervisor has the result
}

type standbyResult struct {
	found  *connPlan // runs and has answered; nil for none
	cand   autoCand  // found's
	silent []autoCand
	// apart says that some could not be asked beside the present server: they
	// take a connection made anew. more, that there are others after these.
	apart, more bool
	// lost says that one answered, and its engine has ended since.
	lost bool
	// exit says that one answered and the exit did not answer over it.
	exit bool
}

// lookAround begins a search for a server to go to from cs.
func (s *autoSupervisor) lookAround(cs ConnState, r autoRules, gen int64) {
	cands := autoCandidatesForConnect(r.pool, cs.ConnRaw, s.pauses.until)
	f := &standbySearch{session: cs.Session, answered: make(chan struct{})}
	if len(cands) > autoMaxAttempts {
		cands, f.more = cands[:autoMaxAttempts], true
	}
	f.ctx, f.stop = beginAttempt(gen)
	context.AfterFunc(f.ctx, f.drop)
	s.search = f
	vlog("info", "auto: %s gives no answer — looking for another server meanwhile", cs.EntryName)
	beside, tun := s.beside, cs.Mode == ModeTUN
	if tun {
		silentTunnel.Add(1)
	}
	go func() {
		f.ask(cands, tun, func(ctx context.Context, c autoCand) (*connPlan, error) { return beside(ctx, c, cs.Mode) })
		if tun {
			silentTunnel.Add(-1)
		}
	}()
}

// ask goes through the servers in their order until one answers.
func (f *standbySearch) ask(cands []autoCand, tun bool, try func(context.Context, autoCand) (*connPlan, error)) {
	type result struct {
		c   autoCand
		p   *connPlan
		err error
	}
	results := make(chan result)
	ctx, enough := context.WithCancel(f.ctx)
	defer enough()
	asked, open := 0, 0
	next := func() {
		if asked == len(cands) || open == standbyWidth || ctx.Err() != nil {
			return
		}
		c := cands[asked]
		asked++
		open++
		go func() {
			p, err := try(ctx, c)
			results <- result{c, p, err}
		}()
	}
	next()
	step := time.NewTicker(standbyStep)
	defer step.Stop()
	for open > 0 {
		select {
		case <-step.C:
			next()
			continue
		case r := <-results:
			open--
			name := autoLabel(r.c.entry)
			switch {
			case r.err == nil:
				if ctx.Err() == nil && f.has(r.p, r.c) {
					vlog("info", "auto: %s answers and is ready to take over", name)
					enough()
					autoKick()
				} else {
					r.p.dropReady()
				}
			case ctx.Err() != nil: // given up
			case errors.Is(r.err, errNewSession), tun && errors.Is(r.err, errLookup) && !netprobe.NoSuchHost(r.err):
				vlog("info", "auto: %s cannot be tried beside the present server: %v", name, r.err)
				f.mu.Lock()
				f.apart = true
				f.mu.Unlock()
			default:
				vlog("info", "auto: %s does not answer either: %v", name, r.err)
				f.mu.Lock()
				f.silent = append(f.silent, r.c)
				f.exit = f.exit || errors.Is(r.err, errExitSilent)
				f.mu.Unlock()
			}
			next()
		}
	}
	f.mu.Lock()
	f.ended = true
	f.mu.Unlock()
	autoKick()
}

// has records the server that answered, and offers it to the connections that
// wait. It reports false when nobody wants it any more.
func (f *standbySearch) has(p *connPlan, c autoCand) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.given || f.ctx.Err() != nil {
		return false
	}
	f.found, f.cand, f.at = p, c, time.Now()
	if b := p.ready; b.legs != nil && b.road == nil { // a road has been offered by the trial
		b.legs.offer(b.leg)
	}
	close(f.answered)
	return true
}

// foundAt is when a server answered; zero when none has.
func (f *standbySearch) foundAt() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.at
}

// drop ends what was found, when it has not been moved to.
func (f *standbySearch) drop() {
	f.mu.Lock()
	p := f.found
	if f.given {
		p = nil
	}
	f.found = nil
	f.mu.Unlock()
	if p != nil {
		p.dropReady()
	}
}

// over reports whether there is a result: a server, or none.
func (f *standbySearch) over() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.found != nil || f.ended
}

// ready reports whether a server has answered.
func (f *standbySearch) ready() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.found != nil
}

// take hands the result over. What was found is the caller's to use or to drop.
func (f *standbySearch) take() standbyResult {
	f.mu.Lock()
	r := f.standbyResult
	f.given = true
	f.mu.Unlock()
	f.stop()
	if r.found != nil && r.found.ready.leg.stopped() {
		r.found.dropReady()
		r.found, r.lost = nil, true
		r.silent = append(r.silent, r.cand)
	}
	return r
}

// callOff ends the search under way, if any, and stops what it has started.
func (s *autoSupervisor) callOff() {
	if s.search != nil {
		s.search.stop()
		s.search = nil
	}
}

// startStandby has a server run beside the connection that is up and reports
// whether it answers; the plan's ready is it.
func (s *autoSupervisor) startStandby(ctx context.Context, c autoCand, mode ConnMode) (*connPlan, error) {
	p, why := planConnection([]*ConfigEntry{c.entry}, c.tabID, mode)
	if why != "" {
		return nil, errors.New(why)
	}
	p.standby = true
	if err := p.startBeside(ctx, s.cm); err != nil {
		return nil, err
	}
	return p, nil
}

// ── the addresses of the servers ─────────────────────────────────────────────

// silentTunnel counts the searches under way behind a tunnel whose server does
// not answer. A question of ours goes into that tunnel like any other program's
// and waits in vain, so an address known from before has to do (lookupServerIP).
var silentTunnel atomic.Int32

// learnAddresses looks up the names of the servers that would come next, while
// there is a server to ask through.
func (s *autoSupervisor) learnAddresses(cs ConnState, r autoRules) {
	if cs.Mode != ModeTUN || cs.Checking || cs.NoAnswer || time.Since(s.learned) < time.Hour {
		return
	}
	s.learned = time.Now()
	cands := autoCandidates(r.pool, cs.ConnRaw, nil)
	go func() {
		for _, c := range cands[:min(len(cands), autoMaxAttempts)] {
			if n, err := link.ParseNode(c.raw); err == nil {
				preResolveHost(n) //nolint:errcheck // asked again when it is needed
			}
		}
	}()
}
