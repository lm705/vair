package core

import (
	"net"
	"net/url"
	"strings"
	"time"
)

// Two servers compared, instead of a verdict on one.
//
// How long a server may be silent before it is given up is a guess, and every
// second of it is one in which nothing opens. The guess is needed only while there
// is nothing to compare with. So the first sign is enough to ask: a connection that
// has had no answer for longer than usual has our check sent out, a check that is
// late has another server started (autoSupervisor.lookEarly), and as soon as that
// one has answered it is offered to the connections that wait (opening). Those
// that are open cannot be moved, only cut, and are cut on proof: the present
// server was asked first and has said nothing for a whole check, while the other
// has answered (autoSupervisor.outdone).
type race struct {
	on    bool   // another server could take the place of the present one
	check string // the host our checks go to
	next  *leg   // the one that answers, while the present one hesitates

	asked, told time.Time // the last question it has answered, and when it did
	refused     time.Time // a connection has been hung up on without an answer
	calm        time.Time // no question on suspicion before
	vain        int       // so many of them were answered, one after the other
}

const (
	// So long without an answer is worth a question: three times what this server
	// usually takes for the first answer to a new connection, within these bounds.
	patienceLeast = 600 * time.Millisecond
	patienceMost  = 2 * time.Second
	// On an open connection, where a site may take its time over a request.
	patienceOpen = time.Second
	// What has come without a pause for so long is a download or a stream, and its
	// end a sign too: nothing on it waits for an answer.
	flowLeast = 3 * time.Second
	flowPause = 500 * time.Millisecond

	// Between two questions on suspicion that the server has answered; twice as long
	// each time.
	calmLeast = time.Second
	calmMost  = livenessSuspectRecheck
	// After so long without one, from the beginning again.
	calmOver = time.Minute
)

// begin is a change of the present server, to one that has just answered.
func (c *race) begin() {
	now := time.Now()
	*c = race{on: c.on, check: c.check, asked: now, told: now}
}

func (l *leg) patience() time.Duration {
	return min(max(3*l.usual, patienceLeast), patienceMost)
}

// mayRace says whether another server could take the place of the present one, and
// where our checks go.
func (s *legSwitch) mayRace(on bool, checkURL string) {
	host := ""
	if u, err := url.Parse(checkURL); err == nil {
		host = u.Hostname()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.race.on, s.race.check = on, host
}

// offer names a server that answers, while the present one is in question. The
// connections that wait are asked of it too, and so are new ones, until it is the
// present server or is withdrawn.
func (s *legSwitch) offer(l *leg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.now == l {
		return
	}
	s.race.next = l
	for r := range s.now.relays {
		if o := r.opening.Load(); o != nil {
			o.askToo(l)
		}
		// The tunnel's questions for names go over one connection, which is open.
		// Cut, they are asked again over one that is not.
		if s.tunnel != nil && r.goesTo(s.tunnel.dns) && r.ends() {
			r.client.Close()
		}
	}
}

// withdraw takes back an offer, and what ahead has done. The server is kept for as
// long as it has connections, like one that was the present server: withdraw reports
// whether it has any. If not, it is the caller's to stop.
func (s *legSwitch) withdraw(l *leg) (kept bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.race.next == l {
		s.race.next = nil
	}
	if s.before != nil && s.now == l { // sent ahead, and not wanted any more (moveOver)
		s.now, s.before = s.before, nil
		s.race.begin()
	}
	if s.closed || len(l.relays) == 0 {
		return false
	}
	s.old = append(s.old, l)
	go s.drain(l)
	return true
}

// advice is what a connection without an answer needs to know: the server to ask
// besides the one it is on, nil for none, and the one for what can be asked once
// only, nil when that is the one it is on.
type advice struct {
	next, once *leg
	unproven   bool // the one it is on has not answered anything yet (ahead)
	laid       *laidTunnels
	patience   time.Duration
	check      string
}

func (s *legSwitch) advise(r *relay) advice {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := advice{patience: s.now.patience(), check: s.race.check}
	switch on := r.on.Load(); {
	case on == s.now && s.before != nil:
		a.once, a.unproven = s.before, true
	case on == s.now:
		a.next, a.once, a.laid = s.race.next, s.race.next, &on.laid
	case on.unproven:
		a.next, a.once, a.unproven = s.now, s.now, true
	}
	return a
}

// isCheck reports whether a connection to dest that begins with b may be our own
// check. In a tunnel dest is an address, and the name is in b.
func (a advice) isCheck(dest string, b []byte) bool {
	if a.check == "" {
		return false
	}
	host, _, err := net.SplitHostPort(dest)
	if err == nil && strings.EqualFold(host, a.check) {
		return true
	}
	name, state := payloadName(b)
	return state == spyFound && strings.EqualFold(name, a.check)
}

// answered is the first answer to a connection, after so long; 0: it had asked for
// nothing.
func (s *legSwitch) answered(r *relay, after time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := r.on.Load()
	l.answered = time.Now()
	switch {
	case after == 0:
	case l.usual == 0:
		l.usual = after
	default:
		l.usual = (7*l.usual + after) / 8
	}
}

// rehome has r be on l, which has answered it. If l has just been ended, nobody
// looks after its connections any more, and this one ends too.
func (s *legSwitch) rehome(r *relay, l *leg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-l.done:
		r.client.Close()
		return
	default:
	}
	if _, open := r.on.Load().relays[r]; open {
		s.put(r, l)
	}
}

// suspect reports whether there is a sign that the present server has gone, and
// one it has not been asked about yet.
func (s *legSwitch) suspect(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &s.race
	if !c.on || s.closed || s.before != nil || now.Before(c.calm) {
		return false
	}
	if c.refused.After(c.told) {
		return true
	}
	patience := s.now.patience()
	if s.now.stalled(now, c.told) >= patience {
		return true
	}
	for r := range s.now.relays {
		r.note(now, c.asked)
		if o := r.opening.Load(); o != nil {
			if at, waits := o.waits(); waits {
				// In a tunnel all of them go to the server: one that has had its answer
				// later speaks for it. Behind the proxy it can be a site that goes
				// around the VPN.
				if at.After(c.asked) && now.Sub(at) >= patience && (s.tunnel == nil || s.now.answered.Before(at)) {
					return true
				}
				continue
			}
		}
		if !r.excused && r.waits(now, c.asked) >= patienceOpen {
			return true
		}
	}
	return false
}

// stalled is how long nothing has come, after a flow that went on past told; 0: there
// was none.
func (l *leg) stalled(now, told time.Time) time.Duration {
	heard, flowing := time.Duration(l.heard.Load()), time.Duration(l.flowing.Load())
	last := programStart.Add(heard)
	if heard-flowing < flowLeast || !last.After(told) {
		return 0
	}
	return now.Sub(last)
}

// waits is since when it has waited for its first answer, and whether it does.
func (o *opening) waits() (since time.Time, does bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.asked, !o.settled && !o.asked.IsZero()
}

// cleared takes down that the present server has answered a question of ours, asked
// on suspicion or not. What waited meanwhile waits for its site.
func (s *legSwitch) cleared(asked time.Time, suspected bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, now := &s.race, time.Now()
	for r := range s.now.relays {
		if r.note(now, c.asked); !r.asked.IsZero() {
			r.excused = true
		}
	}
	if suspected {
		if now.Sub(c.calm) > calmOver {
			c.vain = 0
		}
		c.calm = now.Add(min(calmLeast<<min(c.vain, 5), calmMost))
		c.vain++
	}
	c.asked, c.told, c.refused = asked, now, time.Time{}
}

// hungUp is called for a connection that the engine has ended without an answer:
// it was asked at asked, and the end came took after its last word. It reports
// whether to wait for what comes of it (instead).
func (s *legSwitch) hungUp(r *relay, asked time.Time, took time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, l, now := &s.race, r.on.Load(), time.Now()
	switch {
	case s.closed || l == s.before:
		return false
	case l != s.now || c.next != nil || s.before != nil:
		return true
	case s.tunnel == nil && took < refusalTakes:
		return false // the tunnel's rules are applied before it comes here
	case !c.on || now.Before(c.calm) || !asked.IsZero() && programStart.Add(time.Duration(l.heard.Load())).After(asked):
		return false // or the server has sent something meanwhile
	}
	c.refused = now
	autoKick()
	return true
}

// instead is the server to ask in place of the one r is on, which has ended it at
// since. Without one, wait is whether there may be one yet.
func (s *legSwitch) instead(r *relay, since time.Time) (next *leg, wait bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &s.race
	switch {
	case s.closed:
		return nil, false
	case r.on.Load() != s.now:
		return s.now, false
	case s.before != nil:
		return s.before, false
	case c.next != nil:
		return c.next, false
	}
	return nil, c.on && !c.told.After(since)
}
