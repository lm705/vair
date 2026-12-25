package dpi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vair/internal/enginecfg"

	"vair/internal/killswitch"

	"vair/internal/netprobe"
)

// The fallback to the VPN. While a VPN is connected and the bypass for sites
// runs, Vair checks every few minutes whether the bypass still opens the chosen
// sets; a set it fails to open twice in a row is taken out of the bypass's
// routes and goes where the routing mode sends it — through the VPN — until two
// checks in a row open it again. A strategy that stops working then costs the
// user a reconnect, not the sites; so does an engine that stopped by itself
// (fallbackEngineLost). Off by default (Settings.Fallback), switched in the DPI panel.
//
// The check is the bypass's own path, not the user's route: a connection from
// this program bound to the physical adapter — around the tunnel, where the
// engine catches it as it catches any direct connection — to the address the
// bypass resolver (DoH, BypassDoH) gives for a set's check address. So it
// measures the bypass in every state, the fallen-back one included, where the
// sites themselves are in the tunnel and could not say whether the bypass works
// again. On Windows the kill-switch lets this program out on purpose; on Linux
// its block holds the app in like any program, so there the check waits while
// the block stands.
//
// The routes are written when a connection starts, so a set moving either way
// takes a reconnect, which this does by itself for a plain session. A chain, or
// a session AUTO runs, gets the connection bar's "reconnect to apply" instead:
// the first is rebuilt from several tabs, the second is AUTO's to restart.
//
// The lookups are the control: when none of the names can be resolved over the
// direct path and the VPN carries nothing either, it is the network that is
// down, not the bypass, and the round is not counted. With the VPN working it is
// the bypass's resolver that does not answer, and its sites open for nobody.

// ownSet is the key of the user's own sites among the sets.
const ownSet = "*own"

// The pace of the checks — vars for the tests.
var (
	fbFirst   = 20 * time.Second // after a VPN comes up with the bypass on
	fbEvery   = 3 * time.Minute  // while nothing changes
	fbConfirm = 30 * time.Second // after a first failure, to confirm it
	fbRecheck = time.Minute      // after a fallen set's first success
	fbTick    = 5 * time.Second
	fbProbe   = 8 * time.Second
)

// fbNeed is how many checks in a row move a set either way. Every further
// fall doubles what a set needs to come back, up to fbNeedMax: a strategy
// that works now and then would otherwise reconnect the VPN every few minutes.
// A set that stays open for fbForget checks in a row has a clean record.
const (
	fbNeed    = 2
	fbNeedMax = 16
	fbForget  = 20
)

// needToReturn is how many successes in a row bring back a set that has fallen
// so many times.
func needToReturn(falls int) int {
	need := fbNeed
	for ; falls > 1 && need < fbNeedMax; falls-- {
		need *= 2
	}
	return need
}

// fbMaxOwn bounds the user's own sites a round opens (their front pages).
const fbMaxOwn = 3

var fb struct {
	sync.Mutex
	via     map[string]bool // the sets sent through the VPN
	fails   map[string]int  // failures in a row
	oks     map[string]int  // successes in a row
	falls   map[string]int  // how many times each set has fallen (needToReturn)
	runKey  string          // what the bypass runs on: a new strategy or new sites start over
	next    time.Time
	checked time.Time
	note    string
	busy    bool
}

func fallbackOn() bool {
	return Load().Fallback
}

// fallbackVia is a copy of the sets sent through the VPN; nil when none.
func fallbackVia() map[string]bool {
	fb.Lock()
	defer fb.Unlock()
	if len(fb.via) == 0 {
		return nil
	}
	out := make(map[string]bool, len(fb.via))
	for k := range fb.via {
		out[k] = true
	}
	return out
}

// fallbackViaList is fallbackVia sorted.
func fallbackViaList() []string {
	via := fallbackVia()
	out := make([]string, 0, len(via))
	for k := range via {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// FallenSites are the sites of the bypass that go through the VPN whatever the
// routing mode does with the rest: those of the sets the fallback has taken
// out, or all of them once the engine has stopped by itself.
func FallenSites() []string {
	bypass.Lock()
	run, lost := routedRunLocked(), bypass.lost
	toVPN := bypass.lostToVPN
	bypass.Unlock()
	if !run.on {
		if !lost.on || !toVPN {
			return nil
		}
		return append([]string(nil), lost.routed...)
	}
	via := fallbackVia()
	if len(via) == 0 {
		return nil
	}
	stay := map[string]bool{}
	for _, d := range withoutFallenSets(run.routed, run.bySet, via) {
		stay[d] = true
	}
	var out []string
	for _, d := range run.routed {
		if !stay[d] {
			out = append(out, d)
		}
	}
	return out
}

// fallbackState is what the panel shows.
func fallbackState() (via []string, checked int64, note string) {
	bypass.Lock()
	on, lost := routedRunLocked().on, bypass.lost
	bypass.Unlock()
	if !on && lost.on && Session().Up {
		for set, sites := range lost.bySet {
			if len(sites) > 0 {
				via = append(via, set)
			}
		}
		sort.Strings(via)
		return via, 0, ""
	}
	via = fallbackViaList()
	fb.Lock()
	defer fb.Unlock()
	if !fb.checked.IsZero() {
		checked = fb.checked.Unix()
	}
	return via, checked, fb.note
}

// withoutFallenSets is routed less the sites only the fallen sets bring: a site
// a set still bypassed also names stays.
func withoutFallenSets(routed []string, bySet map[string][]string, via map[string]bool) []string {
	if len(via) == 0 {
		return routed
	}
	keep := map[string]bool{}
	for set, ds := range bySet {
		if !via[set] {
			for _, d := range ds {
				keep[d] = true
			}
		}
	}
	out := make([]string, 0, len(routed))
	for _, d := range routed {
		if keep[d] {
			out = append(out, d)
		}
	}
	return out
}

// fallbackSwitched follows the switch: on, the first check comes soon; off,
// every set goes back to the bypass, and the session is rebuilt if one had left.
// The sites of an engine that has stopped follow it both ways.
func fallbackSwitched(on bool) {
	bypass.Lock()
	lost := !bypass.run.on && len(bypass.lost.routed) > 0 && bypass.lostToVPN != on
	bypass.lostToVPN = on
	bypass.Unlock()
	fb.Lock()
	had := len(fb.via) > 0
	resetFallbackLocked(fb.runKey, time.Now())
	fb.Unlock()
	announce()
	switch {
	case on && lost:
		go Reconnect("the bypass has stopped: its sites go through the VPN")
	case !on && lost:
		go Reconnect("the fallback to the VPN was turned off: the sites of the stopped bypass go where the routing mode sends them")
	case !on && had:
		go Reconnect("the fallback to the VPN was turned off: the sets it had sent through the VPN go around it again")
	}
}

// resetFallbackLocked starts over: no set through the VPN, no counts, the
// first check after fbFirst. fb is held.
func resetFallbackLocked(key string, now time.Time) {
	fb.via, fb.fails, fb.oks, fb.falls = nil, map[string]int{}, map[string]int{}, map[string]int{}
	fb.runKey = key
	fb.next = now.Add(fbFirst)
	fb.checked = time.Time{}
	fb.note = ""
}

// FallbackLoop runs for the life of the program (StartBackground).
func FallbackLoop() {
	t := time.NewTicker(fbTick)
	defer t.Stop()
	for now := range t.C {
		fallbackTick(now)
	}
}

// Notes the panel shows when the check cannot run — fixed phrases, translated
// there.
const (
	fbNoteBlock   = "The kill-switch holds this program in too, so the check waits until it is off."
	fbNoteNetwork = "The last check could not reach the network around the tunnel."
)

// fallbackTick starts a round when one is due.
func fallbackTick(now time.Time) {
	run := runNow()
	key := ""
	if run.on {
		key = run.preset + "|" + run.sig
	}
	on := fallbackOn()
	// Asked before fb is taken, never under it: the connection's state
	// works out "reconnect to apply" from RoutedSig, which takes fb — asked
	// under it, this loop waited on itself, and everything that reads the
	// bypass's routes waited with it.
	note, active := fallbackActive(on, run)
	fb.Lock()
	if key != fb.runKey {
		// The bypass stopped, or runs on other sites or another strategy: what
		// was learnt is about something else. Sets that had gone through the VPN
		// come back with the new run; the session needs its routes rebuilt then.
		had := len(fb.via) > 0 && run.on && on
		resetFallbackLocked(key, now)
		fb.Unlock()
		if had {
			announce()
			go Reconnect("the bypass runs on another strategy or other sites: every set gets a new chance")
		}
		return
	}
	if !active {
		changed := fb.note != note
		fb.note = note
		if fb.next.Before(now.Add(fbFirst)) {
			fb.next = now.Add(fbFirst)
		}
		fb.Unlock()
		if changed {
			announce()
		}
		return
	}
	if fb.busy || now.Before(fb.next) {
		fb.Unlock()
		return
	}
	fb.busy = true
	fb.Unlock()
	go func() {
		results, reachable := fallbackRound(run)
		if !reachable && len(results) > 0 && Session().Up && Carries() {
			Logf("warning", "DPI bypass: its resolver does not answer around the tunnel, and the VPN works — no set opens this way")
			reachable = true
		}
		changed := fallbackRecord(key, results, reachable, time.Now())
		announce()
		if changed {
			Reconnect("the fallback to the VPN moved a set")
		}
	}()
}

// fallbackEngineLost is for an engine that stopped by itself: with the fallback
// on, the sites a live session still sends around the VPN go back into it — on
// the direct path nothing opens them now.
func fallbackEngineLost(run engineRun) {
	if fallbackOn() && len(withoutFallenSets(run.routed, run.bySet, fallbackVia())) > 0 {
		go Reconnect("the bypass has stopped: its sites go through the VPN")
	}
}

// fallbackActive says whether a round may run now, and if a reason should
// show why not. Only with the switch on, a VPN connected (with none there is
// nothing to fall back to), the sites' half running, and no strategy check
// using the engine.
func fallbackActive(on bool, run engineRun) (note string, ok bool) {
	if !on || !run.on || len(run.bySet) == 0 || sitePicking.Load() || vpnPicking.Load() {
		return "", false
	}
	if !Session().Up {
		return "", false
	}
	if runtime.GOOS == "linux" && killswitch.Standing() {
		return fbNoteBlock, false
	}
	return "", true
}

// fallbackTargets are the addresses a round opens per set: a set's check
// addresses, and the front pages of the first of the user's own sites.
func fallbackTargets(run engineRun) map[string][]string {
	out := map[string][]string{}
	checks := map[string][]string{}
	for _, s := range Manifest().Services {
		checks[s.ID] = s.Check
	}
	for set := range run.bySet {
		if set == ownSet {
			for i, d := range run.own {
				if i >= fbMaxOwn {
					break
				}
				out[set] = append(out[set], "https://"+d+"/")
			}
			continue
		}
		for _, c := range checks[set] {
			if u, err := url.Parse(c); err == nil && u.Scheme == "https" && u.Hostname() != "" {
				out[set] = append(out[set], c)
			}
		}
	}
	return out
}

// fallbackRound opens every set's addresses over the direct path at once:
// a set passes when any of them opens. reachable is false when no name could
// be resolved at all — the network around the tunnel is down, and the round
// says nothing about the bypass.
var fallbackRound = func(run engineRun) (results map[string]bool, reachable bool) {
	targets := fallbackTargets(run)
	p, err := newDirectProber()
	if err != nil {
		Logf("warning", "DPI bypass, fallback to the VPN: %v", err)
		return nil, false
	}
	type res struct {
		set      string
		ok, resd bool
	}
	ch := make(chan res)
	n := 0
	for set, urls := range targets {
		for _, u := range urls {
			n++
			go func(set, u string) {
				ok, resolved := p.open(u)
				ch <- res{set, ok, resolved}
			}(set, u)
		}
	}
	results = map[string]bool{}
	for i := 0; i < n; i++ {
		r := <-ch
		if r.resd {
			reachable = true
		}
		if _, seen := results[r.set]; !seen {
			results[r.set] = false
		}
		if r.ok {
			results[r.set] = true
		}
	}
	return results, reachable
}

// fallbackRecord counts a round and moves the sets that have earned it;
// it reports whether any moved. A round for a run that has since changed is
// dropped.
func fallbackRecord(key string, results map[string]bool, reachable bool, now time.Time) bool {
	fb.Lock()
	defer fb.Unlock()
	fb.busy = false
	if key != fb.runKey {
		return false
	}
	fb.checked = now
	if !reachable {
		fb.note = fbNoteNetwork
		fb.next = now.Add(fbConfirm)
		return false
	}
	fb.note = ""
	if fb.fails == nil {
		fb.fails, fb.oks, fb.falls = map[string]int{}, map[string]int{}, map[string]int{}
	}
	changed := false
	pending := false
	var sets []string
	for set := range results {
		sets = append(sets, set)
	}
	sort.Strings(sets)
	for _, set := range sets {
		if results[set] {
			fb.oks[set]++
			fb.fails[set] = 0
		} else {
			fb.fails[set]++
			fb.oks[set] = 0
		}
		switch {
		case !fb.via[set] && fb.fails[set] >= fbNeed:
			if fb.via == nil {
				fb.via = map[string]bool{}
			}
			fb.via[set] = true
			fb.oks[set] = 0
			fb.falls[set]++
			changed = true
			Logf("warning", "DPI bypass: the bypass did not open %s twice in a row — its sites go through the VPN until it opens them %d times in a row", setLabel(set), needToReturn(fb.falls[set]))
		case fb.via[set] && fb.oks[set] >= needToReturn(fb.falls[set]):
			delete(fb.via, set)
			fb.oks[set] = 0
			changed = true
			Logf("info", "DPI bypass: the bypass opens %s again — its sites go around the VPN again", setLabel(set))
		case !fb.via[set] && fb.oks[set] >= fbForget:
			delete(fb.falls, set)
		case !fb.via[set] && fb.fails[set] > 0, fb.via[set] && fb.oks[set] > 0 && fb.oks[set] < fbNeed:
			pending = true
		}
	}
	switch {
	case pending:
		// Halfway either way: confirm sooner than the usual pace.
		d := fbRecheck
		for set := range results {
			if !fb.via[set] && fb.fails[set] > 0 {
				d = fbConfirm
			}
		}
		fb.next = now.Add(d)
	default:
		fb.next = now.Add(fbEvery)
	}
	return changed
}

// setLabel names a set for the log.
func setLabel(set string) string {
	if set == ownSet {
		return "your own sites"
	}
	return "the set " + strconv.Quote(set)
}

// ── the direct path ──────────────────────────────────────────────────────────

// directProber opens addresses the way the bypass sees them: from a socket on
// the physical adapter, names looked up over the bypass resolver.
type directProber struct {
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	dns  []string // the adapter's own IPv4 resolvers, for "Direct DNS: system"
}

func newDirectProber() (*directProber, error) {
	dial, dns, err := directPathDialer()
	if err != nil {
		return nil, err
	}
	return &directProber{dial: dial, dns: dns}, nil
}

// open fetches rawURL over the direct path: ok when any answer comes back,
// resolved when its name could at least be looked up.
func (p *directProber) open(rawURL string) (ok, resolved bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), fbProbe)
	defer cancel()
	ips, err := p.lookup(ctx, u.Hostname())
	if err != nil || len(ips) == 0 {
		return false, false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	target := net.JoinHostPort(ips[0].String(), port)
	tr := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   fbProbe,
		ResponseHeaderTimeout: fbProbe,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return p.dial(ctx, "tcp4", target)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, true
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, true
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 2048)) //nolint:errcheck
	resp.Body.Close()
	return true, true
}

// lookup resolves host the way the bypass's sites are resolved: over DoH at
// the bypass resolver, or at Direct DNS when the user chose that.
func (p *directProber) lookup(ctx context.Context, host string) ([]net.IP, error) {
	if addr, port, path, ok := enginecfg.BypassDoH(Load().DNS, IPv6()); ok {
		if port == 0 {
			port = 443
		}
		return p.doh(ctx, "https://"+net.JoinHostPort(addr, strconv.Itoa(port))+path, host)
	}
	server := ""
	if v := DirectDNS(); !strings.EqualFold(v, enginecfg.DirectDNSSystem) {
		d := enginecfg.DirectDNS(v, IPv6())
		if d.Type == "https" {
			return p.doh(ctx, d.URL(), host)
		}
		server = d.Addr()
	} else if len(p.dns) > 0 {
		server = net.JoinHostPort(p.dns[0], "53")
	}
	if server == "" {
		return nil, errors.New("no resolver for the direct path")
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return p.dial(ctx, "udp", server)
	}}
	return r.LookupIP(ctx, "ip4", host)
}

// doh asks endpoint for host's IPv4 addresses (RFC 8484 POST), over the direct
// path. HTTP/2, which Quad9 requires.
func (p *directProber) doh(ctx context.Context, endpoint, host string) ([]net.IP, error) {
	q, err := netprobe.QueryA(host)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		Proxy:               nil,
		ForceAttemptHTTP2:   true,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: fbProbe,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return p.dial(ctx, "tcp", addr)
		},
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return netprobe.AnswersA(body)
}
