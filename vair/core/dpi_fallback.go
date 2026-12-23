package core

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
// (fallbackEngineLost). Off by default (DPIFallback), switched in the DPI panel.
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

// dpiOwnSet is the key of the user's own sites among the sets.
const dpiOwnSet = "*own"

// The pace of the checks — vars for the tests.
var (
	dpiFBFirst   = 20 * time.Second // after a VPN comes up with the bypass on
	dpiFBEvery   = 3 * time.Minute  // while nothing changes
	dpiFBConfirm = 30 * time.Second // after a first failure, to confirm it
	dpiFBRecheck = time.Minute      // after a fallen set's first success
	dpiFBTick    = 5 * time.Second
	dpiFBProbe   = 8 * time.Second
)

// dpiFBNeed is how many checks in a row move a set either way. Every further
// fall doubles what a set needs to come back, up to dpiFBNeedMax: a strategy
// that works now and then would otherwise reconnect the VPN every few minutes.
// A set that stays open for dpiFBForget checks in a row has a clean record.
const (
	dpiFBNeed    = 2
	dpiFBNeedMax = 16
	dpiFBForget  = 20
)

// needToReturn is how many successes in a row bring back a set that has fallen
// so many times.
func needToReturn(falls int) int {
	need := dpiFBNeed
	for ; falls > 1 && need < dpiFBNeedMax; falls-- {
		need *= 2
	}
	return need
}

// dpiFBMaxOwn bounds the user's own sites a round opens (their front pages).
const dpiFBMaxOwn = 3

var dpiFB struct {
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

func dpiFallbackOn() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.DPIFallback
}

// dpiFallbackVia is a copy of the sets sent through the VPN; nil when none.
func dpiFallbackVia() map[string]bool {
	dpiFB.Lock()
	defer dpiFB.Unlock()
	if len(dpiFB.via) == 0 {
		return nil
	}
	out := make(map[string]bool, len(dpiFB.via))
	for k := range dpiFB.via {
		out[k] = true
	}
	return out
}

// dpiFallbackViaList is dpiFallbackVia sorted.
func dpiFallbackViaList() []string {
	via := dpiFallbackVia()
	out := make([]string, 0, len(via))
	for k := range via {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// dpiFallbackState is what the panel shows.
func dpiFallbackState() (via []string, checked int64, note string) {
	via = dpiFallbackViaList()
	dpiFB.Lock()
	defer dpiFB.Unlock()
	if !dpiFB.checked.IsZero() {
		checked = dpiFB.checked.Unix()
	}
	return via, checked, dpiFB.note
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

// dpiFallbackSwitched follows the switch: on, the first check comes soon; off,
// every set goes back to the bypass, and the session is rebuilt if one had left.
func dpiFallbackSwitched(on bool) {
	dpiFB.Lock()
	had := len(dpiFB.via) > 0
	resetFallbackLocked(dpiFB.runKey, time.Now())
	dpiFB.Unlock()
	broadcastDPI()
	if !on && had {
		go dpiReconnect("the fallback to the VPN was turned off: the sets it had sent through the VPN go around it again")
	}
}

// resetFallbackLocked starts over: no set through the VPN, no counts, the
// first check after dpiFBFirst. dpiFB is held.
func resetFallbackLocked(key string, now time.Time) {
	dpiFB.via, dpiFB.fails, dpiFB.oks, dpiFB.falls = nil, map[string]int{}, map[string]int{}, map[string]int{}
	dpiFB.runKey = key
	dpiFB.next = now.Add(dpiFBFirst)
	dpiFB.checked = time.Time{}
	dpiFB.note = ""
}

// dpiFallbackLoop runs for the life of the program (StartBackground).
func dpiFallbackLoop() {
	t := time.NewTicker(dpiFBTick)
	defer t.Stop()
	for now := range t.C {
		dpiFallbackTick(now)
	}
}

// Notes the panel shows when the check cannot run — fixed phrases, translated
// there.
const (
	dpiFBNoteBlock   = "The kill-switch holds this program in too, so the check waits until it is off."
	dpiFBNoteNetwork = "The last check could not reach the network around the tunnel."
)

// dpiFallbackTick starts a round when one is due.
func dpiFallbackTick(now time.Time) {
	run := dpiRunNow()
	key := ""
	if run.on {
		key = run.preset + "|" + run.sig
	}
	on := dpiFallbackOn()
	// Asked before dpiFB is taken, never under it: the connection's state
	// works out "reconnect to apply" from dpiRoutedSig, which takes dpiFB — asked
	// under it, this loop waited on itself, and everything that reads the
	// bypass's routes waited with it.
	note, active := dpiFallbackActive(on, run)
	dpiFB.Lock()
	if key != dpiFB.runKey {
		// The bypass stopped, or runs on other sites or another strategy: what
		// was learnt is about something else. Sets that had gone through the VPN
		// come back with the new run; the session needs its routes rebuilt then.
		had := len(dpiFB.via) > 0 && run.on && on
		resetFallbackLocked(key, now)
		dpiFB.Unlock()
		if had {
			broadcastDPI()
			go dpiReconnect("the bypass runs on another strategy or other sites: every set gets a new chance")
		}
		return
	}
	if !active {
		changed := dpiFB.note != note
		dpiFB.note = note
		if dpiFB.next.Before(now.Add(dpiFBFirst)) {
			dpiFB.next = now.Add(dpiFBFirst)
		}
		dpiFB.Unlock()
		if changed {
			broadcastDPI()
		}
		return
	}
	if dpiFB.busy || now.Before(dpiFB.next) {
		dpiFB.Unlock()
		return
	}
	dpiFB.busy = true
	dpiFB.Unlock()
	go func() {
		results, reachable := dpiFallbackRound(run)
		if !reachable && len(results) > 0 && vpnCarries() {
			vlog("warning", "DPI bypass: its resolver does not answer around the tunnel, and the VPN works — no set opens this way")
			reachable = true
		}
		changed := dpiFallbackRecord(key, results, reachable, time.Now())
		broadcastDPI()
		if changed {
			dpiReconnect("the fallback to the VPN moved a set")
		}
	}()
}

// vpnCarries is whether the connection carries traffic at this moment.
var vpnCarries = func() bool {
	ok, _ := probeLiveTunnel(state.conn)
	return ok && state.conn.snap().Status == ConnConnected // no connection passes the check too
}

// fallbackEngineLost is for an engine that stopped by itself: with the fallback
// on, the sites a live session still sends around the VPN go back into it — on
// the direct path nothing opens them now.
func fallbackEngineLost(run dpiRun) {
	if dpiFallbackOn() && len(withoutFallenSets(run.routed, run.bySet, dpiFallbackVia())) > 0 {
		go dpiReconnect("the bypass has stopped: its sites go through the VPN")
	}
}

// dpiFallbackActive says whether a round may run now, and if a reason should
// show why not. Only with the switch on, a VPN connected (with none there is
// nothing to fall back to), the sites' half running, and no strategy check
// using the engine.
func dpiFallbackActive(on bool, run dpiRun) (note string, ok bool) {
	if !on || !run.on || len(run.bySet) == 0 || dpiPicking.Load() || dpiVPNPicking.Load() {
		return "", false
	}
	if state.conn.snap().Status != ConnConnected {
		return "", false
	}
	if runtime.GOOS == "linux" && killswitch.Standing() {
		return dpiFBNoteBlock, false
	}
	return "", true
}

// dpiFallbackTargets are the addresses a round opens per set: a set's check
// addresses, and the front pages of the first of the user's own sites.
func dpiFallbackTargets(run dpiRun) map[string][]string {
	out := map[string][]string{}
	checks := map[string][]string{}
	for _, s := range DPIManifest().Services {
		checks[s.ID] = s.Check
	}
	for set := range run.bySet {
		if set == dpiOwnSet {
			for i, d := range run.own {
				if i >= dpiFBMaxOwn {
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

// dpiFallbackRound opens every set's addresses over the direct path at once:
// a set passes when any of them opens. reachable is false when no name could
// be resolved at all — the network around the tunnel is down, and the round
// says nothing about the bypass.
var dpiFallbackRound = func(run dpiRun) (results map[string]bool, reachable bool) {
	targets := dpiFallbackTargets(run)
	p, err := newDirectProber()
	if err != nil {
		vlog("warning", "DPI bypass, fallback to the VPN: %v", err)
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

// dpiFallbackRecord counts a round and moves the sets that have earned it;
// it reports whether any moved. A round for a run that has since changed is
// dropped.
func dpiFallbackRecord(key string, results map[string]bool, reachable bool, now time.Time) bool {
	dpiFB.Lock()
	defer dpiFB.Unlock()
	dpiFB.busy = false
	if key != dpiFB.runKey {
		return false
	}
	dpiFB.checked = now
	if !reachable {
		dpiFB.note = dpiFBNoteNetwork
		dpiFB.next = now.Add(dpiFBConfirm)
		return false
	}
	dpiFB.note = ""
	if dpiFB.fails == nil {
		dpiFB.fails, dpiFB.oks, dpiFB.falls = map[string]int{}, map[string]int{}, map[string]int{}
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
			dpiFB.oks[set]++
			dpiFB.fails[set] = 0
		} else {
			dpiFB.fails[set]++
			dpiFB.oks[set] = 0
		}
		switch {
		case !dpiFB.via[set] && dpiFB.fails[set] >= dpiFBNeed:
			if dpiFB.via == nil {
				dpiFB.via = map[string]bool{}
			}
			dpiFB.via[set] = true
			dpiFB.oks[set] = 0
			dpiFB.falls[set]++
			changed = true
			vlog("warning", "DPI bypass: the bypass did not open %s twice in a row — its sites go through the VPN until it opens them %d times in a row", setLabel(set), needToReturn(dpiFB.falls[set]))
		case dpiFB.via[set] && dpiFB.oks[set] >= needToReturn(dpiFB.falls[set]):
			delete(dpiFB.via, set)
			dpiFB.oks[set] = 0
			changed = true
			vlog("info", "DPI bypass: the bypass opens %s again — its sites go around the VPN again", setLabel(set))
		case !dpiFB.via[set] && dpiFB.oks[set] >= dpiFBForget:
			delete(dpiFB.falls, set)
		case !dpiFB.via[set] && dpiFB.fails[set] > 0, dpiFB.via[set] && dpiFB.oks[set] > 0 && dpiFB.oks[set] < dpiFBNeed:
			pending = true
		}
	}
	switch {
	case pending:
		// Halfway either way: confirm sooner than the usual pace.
		d := dpiFBRecheck
		for set := range results {
			if !dpiFB.via[set] && dpiFB.fails[set] > 0 {
				d = dpiFBConfirm
			}
		}
		dpiFB.next = now.Add(d)
	default:
		dpiFB.next = now.Add(dpiFBEvery)
	}
	return changed
}

// setLabel names a set for the log.
func setLabel(set string) string {
	if set == dpiOwnSet {
		return "your own sites"
	}
	return "the set " + strconv.Quote(set)
}

// dpiReconnect is reconnectForDPI; a variable for the tests.
var dpiReconnect func(why string)

func init() { dpiReconnect = reconnectForDPI }

// reconnectForDPI rebuilds the live session's routes by connecting it again. A
// chain or an AUTO session is left to the connection bar's "reconnect to apply".
func reconnectForDPI(why string) {
	cs := state.conn.snap()
	if cs.Status != ConnConnected {
		return
	}
	if len(cs.Chain) > 0 || autoManaged.Load() {
		vlog("info", "DPI bypass: %s — reconnect to apply it (the connection bar says so)", why)
		return
	}
	reconnectLive(cs, "DPI bypass: "+why)
}

// ── the direct path ──────────────────────────────────────────────────────────

// directProber opens addresses the way the bypass sees them: from a socket on
// the physical adapter, names looked up over the bypass resolver.
type directProber struct {
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	dns  []string // the adapter's own resolvers, for "Direct DNS: system"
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
	ctx, cancel := context.WithTimeout(context.Background(), dpiFBProbe)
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
		TLSHandshakeTimeout:   dpiFBProbe,
		ResponseHeaderTimeout: dpiFBProbe,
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
	if addr, port, path, ok := enginecfg.BypassDoH(currentDPIDNS()); ok {
		if port == 0 {
			port = 443
		}
		return p.doh(ctx, "https://"+net.JoinHostPort(addr, strconv.Itoa(port))+path, host)
	}
	server := ""
	if v := currentDirectDNS(); !strings.EqualFold(v, enginecfg.DirectDNSSystem) {
		server = enginecfg.DirectDNSAddress(v)
	} else if len(p.dns) > 0 {
		server = p.dns[0]
	}
	if server == "" {
		return nil, errors.New("no resolver for the direct path")
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return p.dial(ctx, "udp4", net.JoinHostPort(server, "53"))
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
		TLSHandshakeTimeout: dpiFBProbe,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return p.dial(ctx, "tcp4", addr)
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
