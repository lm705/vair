package core

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func freeTunnels(l *leg) (n int) {
	l.laid.mu.Lock()
	defer l.laid.mu.Unlock()
	for _, t := range l.laid.free {
		n += len(t)
	}
	return n
}

// A program that comes back for a connection that has been cut finds the way to the
// site open, and one that has not been there before does not get it.
func TestTheWayIsOpenForAProgramThatComesBack(t *testing.T) {
	withFakeEngines(t)
	for _, label := range []string{"proxy-http", "proxy-socks", relayLabelTUN} {
		a, b := newProxyEngine(t, "A", answers("A")), newProxyEngine(t, "B", answers("B"))
		var requests int
		b.pause = func() { requests++ }
		b.leg.sniffs = sniffsNot
		s := newLegSwitch(a.leg)
		hello, dest := helloFor(t, "example.com", false), "203.0.113.5:443"
		open := opens(t, s, label, dest, hello)
		open.answeredBy()
		opens(t, s, label, "203.0.113.9:80", []byte("GET / HTTP/1.1\r\n\r\n")).answeredBy() // not TLS
		s.ahead(b.leg)
		s.lay(a.leg, b.leg)
		waitUntil(t, "a tunnel is laid", time.Second, func() bool { return freeTunnels(b.leg) > 0 })
		time.Sleep(20 * time.Millisecond)
		if n := freeTunnels(b.leg); n != 1 || len(b.heard()) != 0 {
			t.Fatalf("%s: %d tunnels, %d words on them", label, n, len(b.heard()))
		}
		// Until B has answered it could not go back from one.
		if got := opens(t, s, label, dest, hello).answeredBy(); got != "B" || freeTunnels(b.leg) != 1 {
			t.Errorf("%s: answered by %q before B is in use, %d tunnels left", label, got, freeTunnels(b.leg))
		}
		s.follow(b.leg)
		s.dropOld("another has been chosen")
		had := requests
		p := opens(t, s, label, dest, hello)
		if got := p.answeredBy(); got != "B" || freeTunnels(b.leg) != 0 {
			t.Errorf("%s: answered by %q, %d tunnels left", label, got, freeTunnels(b.leg))
		}
		if label == "proxy-http" && requests != had {
			t.Error("the way has been asked for again")
		}
		if n := b.leg.counter.ServerDown.Load(); n == 0 {
			t.Errorf("%s: what comes over it is not counted", label)
		}
		if got := opens(t, s, label, dest, hello).answeredBy(); got != "B" {
			t.Errorf("%s: without one: %q", label, got)
		}
	}
}

func TestATunnelThatIsOver(t *testing.T) {
	a, b := newProxyEngine(t, "A", answers("A")), newProxyEngine(t, "B", answers("B"))
	b.leg.sniffs = sniffsNot
	s := newLegSwitch(a.leg)
	hello := helloFor(t, "example.com", false)
	opens(t, s, "proxy-http", "example.com:443", hello).answeredBy()
	s.lay(a.leg, b.leg)
	waitUntil(t, "a tunnel is laid", time.Second, func() bool { return freeTunnels(b.leg) == 1 })
	b.leg.laid.mu.Lock()
	for _, tunnels := range b.leg.laid.free { // over, and nobody has noticed
		tunnels[0].conn.(*net.TCPConn).CloseRead() //nolint:errcheck
	}
	b.leg.laid.mu.Unlock()
	s.follow(b.leg)
	p := opens(t, s, "proxy-http", "example.com:443", hello)
	if got := p.answeredBy(); got != "B" {
		t.Errorf("a program that comes for it is answered by %q", got)
	}
	if s.closed || freeTunnels(b.leg) != 0 {
		t.Error("the tunnel is still there")
	}

	// One the site has ended is not given to anybody.
	here, there := net.Pipe()
	b.leg.laid.over = false
	b.leg.laid.add("ended", there, nil)
	here.Close()
	time.Sleep(20 * time.Millisecond)
	if b.leg.laid.take([]byte("ended")) != nil {
		t.Error("a tunnel that has ended is taken")
	}
	b.leg.laid.close()
	here, there = net.Pipe()
	b.leg.laid.add("late", there, nil)
	if _, err := here.Read(make([]byte, 1)); err != io.EOF || freeTunnels(b.leg) != 0 {
		t.Errorf("one laid too late is kept: %v", err)
	}
}

// Not laid where the first words decide: they are not there yet.
func TestWhereNoTunnelIsLaid(t *testing.T) {
	type m = map[string]interface{}
	type l = []interface{}
	names := m{"inbounds": l{m{"sniffing": m{}}}}
	for want, cfgs := range map[sniffing][]m{
		sniffsNot: {{}, {"inbounds": l{m{"tag": "http"}}, "routing": m{"rules": l{m{"network": "tcp,udp"}}}}},
		sniffsNames: {names,
			{"route": m{"rules": l{m{"action": "sniff"}, m{"protocol": "dns", "action": "hijack-dns"}}}},
			{"inbounds": names["inbounds"], "routing": m{"rules": l{m{"protocol": []string{"bittorrent"}}}}}},
		sniffsForRules: {
			{"inbounds": names["inbounds"], "routing": m{"rules": l{m{"protocol": []string{"tls"}}}}},
			{"route": m{"rules": l{m{"action": "sniff"}, m{"type": "logical", "rules": l{m{"protocol": []string{"bittorrent", "tls"}}}}}}}},
	} {
		for _, cfg := range cfgs {
			if got := sniffingOf(cfg); got != want {
				t.Errorf("%v: %d, want %d", cfg, got, want)
			}
		}
	}
	for _, c := range []struct {
		sniffs       sniffing
		name, number bool
	}{{sniffsNot, true, true}, {sniffsNames, true, false}, {sniffsForRules, false, false}} {
		leg := &leg{sniffs: c.sniffs}
		if leg.laysTo("example.com:443") != c.name || leg.laysTo("203.0.113.5:443") != c.number || c.name && leg.laysTo("nonsense") && c.sniffs == sniffsNames {
			t.Errorf("%d: a name %v, an address %v", c.sniffs, leg.laysTo("example.com:443"), leg.laysTo("203.0.113.5:443"))
		}
	}
}

// Of many the ones used last, and not one site alone.
func TestHowManyTunnelsAreLaid(t *testing.T) {
	a, b := newProxyEngine(t, "A", answers("A")), newProxyEngine(t, "B", answers("B"))
	b.leg.sniffs = sniffsNot
	s := newLegSwitch(a.leg)
	for i := range laidMost + 10 {
		o := &opening{port: func(l *leg) int { return l.http }}
		r := s.begin(nopConn{})
		r.opening.Store(o)
		dest := "site" + strings.Repeat("x", i/3) + ":443" // three to each
		r.tls.Store(&tunnelRequest{dest: dest, head: []byte("CONNECT " + dest + " HTTP/1.1\r\n\r\n")})
		r.last.Store(int64(sinceStart()) + int64(i))
	}
	idle := s.begin(nopConn{}) // nobody has said anything on it for long
	idle.opening.Store(&opening{port: func(l *leg) int { return l.http }})
	idle.tls.Store(&tunnelRequest{dest: "idle:443", head: []byte("CONNECT idle:443 HTTP/1.1\r\n\r\n")})
	idle.last.Store(int64(sinceStart() - 2*laidLately))
	s.lay(a.leg, b.leg)
	want := (laidMost + 10 + 2) / 3 * laidEach
	want = min(want, laidMost)
	waitUntil(t, "they are laid", 2*time.Second, func() bool { return freeTunnels(b.leg) >= want-1 })
	time.Sleep(30 * time.Millisecond)
	b.leg.laid.mu.Lock()
	defer b.leg.laid.mu.Unlock()
	total := 0
	for dest, tunnels := range b.leg.laid.free {
		if total += len(tunnels); len(tunnels) > laidEach || strings.Contains(dest, "idle") {
			t.Errorf("%d for %q", len(tunnels), dest)
		}
	}
	if total > laidMost {
		t.Errorf("%d in all", total)
	}
}

// Programs and the change in whatever order: every one is answered, by either.
func TestTunnelsAndProgramsAtTheSameTime(t *testing.T) {
	withFakeEngines(t)
	hello := helloFor(t, "example.com", false)
	for range 6 {
		a, b := newProxyEngine(t, "A", answers("A")), newProxyEngine(t, "B", answers("B"))
		b.leg.sniffs = sniffsNot
		s := newLegSwitch(a.leg)
		for i := range 4 {
			opens(t, s, []string{"proxy-http", "proxy-socks"}[i%2], "example.com:443", hello).answeredBy()
		}
		got := make(chan string, 24)
		for i := range cap(got) {
			go func() {
				time.Sleep(time.Duration(i) * time.Millisecond)
				got <- opens(t, s, []string{"proxy-http", "proxy-socks"}[i%2], "example.com:443", hello).answeredBy()
			}()
		}
		time.Sleep(3 * time.Millisecond)
		s.ahead(b.leg)
		s.lay(a.leg, b.leg)
		time.Sleep(6 * time.Millisecond)
		s.follow(b.leg)
		for range cap(got) {
			if who := <-got; who != "A" && who != "B" {
				t.Errorf("answered by %q", who)
			}
		}
	}
}
