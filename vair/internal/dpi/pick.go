package dpi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"vair/helper/api"

	"vair/internal/killswitch"
)

// The preset picker (3.0.0). Which preset gets through depends on the network —
// on the DPI the provider runs — so the only way to know is to try. This opens
// a few addresses of the chosen sites first with the bypass off (to learn which
// of them are blocked at all), then once per preset with the engine running on
// it, and reports for every preset which sites it opened. Nothing is applied by
// itself: the user sees which presets work and picks one, the best offered first.
//
// What "opened" means is deliberately loose: a TLS handshake that completes and
// any HTTP answer, whatever its status. A DPI block shows as a reset, a stall or
// a broken handshake; a 403 or a redirect is the site itself answering.
// Discord's voice, checked with Discord when the game filter is on, is an
// answer to its first UDP packet (pick_voice.go).
//
// The requests go straight out of this machine, as the bypass's own traffic
// does — that is the path being measured. So the check refuses to run while a
// tun session is up (some requests would enter the tunnel and pass for
// reasons that have nothing to do with the preset) and while a block is standing
// (they would be stopped by it).

// PickTarget is one address the picker opens — or, Kind "voice", Discord's
// voice servers, asked over UDP (pick_voice.go).
type PickTarget struct {
	Host string `json:"host"`
	URL  string `json:"url"`
	Kind string `json:"kind,omitempty"`
}

// PickProbe is one address tried once.
type PickProbe struct {
	OK bool `json:"ok"`
	Ms int  `json:"ms,omitempty"`
	// Err says how it failed: dns, timeout, reset, refused, tls or other.
	Err string `json:"err,omitempty"`
}

// PickRow is one pass over the addresses: with the bypass off (the baseline)
// or with the engine on one preset.
type PickRow struct {
	Preset string      `json:"preset"`
	Probes []PickProbe `json:"probes"`
	// Passed counts the addresses that opened; Unblocked, those of them that did
	// not open without the bypass — what the preset is for.
	Passed    int `json:"passed"`
	Unblocked int `json:"unblocked"`
	AvgMs     int `json:"avg_ms,omitempty"`
	// Error: the engine would not start on this preset, so nothing was tried.
	Error string `json:"error,omitempty"`
}

// PickState is the picker's progress and result, sent to the window as
// dpi_pick events and kept until the next run.
type PickState struct {
	Running bool `json:"running"`
	// Step counts the passes done, of Steps (the baseline and every preset).
	Step  int `json:"step"`
	Steps int `json:"steps"`
	// Current is what is being tried now: "" for the baseline, else a preset.
	Current  string       `json:"current"`
	Targets  []PickTarget `json:"targets"`
	Baseline *PickRow     `json:"baseline,omitempty"`
	Rows     []PickRow    `json:"rows"`
	// Blocked counts the addresses that did not open without the bypass.
	Blocked int `json:"blocked"`
	// Working are the presets that opened every blocked address; Best is the one
	// offered first (most opened, then fastest). Empty when nothing is blocked
	// or no preset helped.
	Working []string `json:"working"`
	Best    string   `json:"best,omitempty"`
	// Error is why the check stopped by itself before its end.
	Error     string `json:"error,omitempty"`
	Cancelled bool   `json:"cancelled,omitempty"`
	Finished  int64  `json:"finished,omitempty"`
}

var (
	sitePicking atomic.Bool
	sitePick    struct {
		sync.Mutex
		st     PickState
		cancel context.CancelFunc
	}
)

// pickProbeTimeout is how long one address gets. A blocked one usually
// stalls rather than failing fast, so this is most of what a run costs.
var pickProbeTimeout = 7 * time.Second

// pickSettle is the pause after the engine starts before the first request:
// the capture filter is in place by then.
var pickSettle = 600 * time.Millisecond

// maxPickTargets bounds the addresses one run opens.
const maxPickTargets = 12

// pickSites is what the engine works on during the picker's passes: the sites
// it checks, chosen apart from the bypass's own (PickSets, PickSites) —
// a check of a site the bypass does not yet cover would otherwise measure a
// preset that never touched it. planStart reads it while on.
var pickSites struct {
	sync.Mutex
	on       bool
	services []string
	own      []string
	// bare leaves the sites out altogether: the pass without the bypass, with
	// the VPN servers' half still running.
	bare bool
	// addrs are the checked sites' addresses, each asked for once in a check
	// (dialSite): the next passes measure the strategy, not the resolver.
	addrs map[string]string
}

// pickChoice is what a check opens, as chosen: the picker's own sets and
// sites, or — never chosen — the bypass's.
func pickChoice(m api.DPIManifest) (sets, sites []string) {
	chosen := Load()
	sets, raw := chosen.PickSets, chosen.PickSites
	sel, _ := planSelection(m)
	if sets == nil {
		sets = sel.services
	} else {
		sets = reconcileServices(sets, m)
	}
	if raw == nil {
		sites = sel.own
	} else {
		sites = cleanHosts(raw)
	}
	return sets, sites
}

// PickStatus is the picker's state now.
func PickStatus() PickState {
	sitePick.Lock()
	defer sitePick.Unlock()
	return clonePick(sitePick.st)
}

func clonePick(s PickState) PickState {
	out := s
	out.Targets = append([]PickTarget(nil), s.Targets...)
	out.Working = append([]string{}, s.Working...)
	out.Rows = make([]PickRow, len(s.Rows))
	for i, r := range s.Rows {
		r.Probes = append([]PickProbe(nil), r.Probes...)
		out.Rows[i] = r
	}
	if s.Baseline != nil {
		b := *s.Baseline
		b.Probes = append([]PickProbe(nil), b.Probes...)
		out.Baseline = &b
	}
	return out
}

func broadcastPick() {
	Emit("dpi_pick", PickStatus())
}

// pickAllowed says why a check cannot run now, or nil.
func pickAllowed() error {
	if s := Session(); (s.Up || s.Coming) && s.TUN {
		return errors.New("disconnect the tun session for the check: some of its requests would go into the tunnel and the result would be wrong (in proxy mode it can run)")
	}
	if killswitch.Standing() {
		return errors.New("a kill-switch block is standing: the check's requests would be stopped by it")
	}
	return nil
}

// pickTargets are the addresses a check opens: the check addresses of the
// chosen sets, then the chosen sites (their front page). With voice, Discord's
// voice comes right after Discord's addresses. At most maxPickTargets, no host
// twice.
func pickTargets(m api.DPIManifest, sets, sites []string, voice bool) []PickTarget {
	var out []PickTarget
	seen := map[string]bool{}
	add := func(raw string) {
		if len(out) >= maxPickTargets {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return
		}
		h := strings.ToLower(u.Hostname())
		if seen[h] {
			return
		}
		seen[h] = true
		out = append(out, PickTarget{Host: h, URL: u.String()})
	}
	for _, id := range sets {
		for _, s := range m.Services {
			if s.ID == id {
				for _, c := range s.Check {
					add(c)
				}
			}
		}
		if voice && id == discordVoiceService && len(out) < maxPickTargets && !seen[voiceTargetHost] {
			seen[voiceTargetHost] = true
			out = append(out, PickTarget{Host: voiceTargetHost, Kind: voiceTargetKind})
		}
	}
	for _, d := range sites {
		add("https://" + d + "/")
	}
	return out
}

// StartPick starts a check of the strategies of one group in the background
// — the group the panel's list is filtered on (PickGroup): forty strategies
// were a check of the better part of an hour, and the ones being compared are
// the ones in view. Progress and the result arrive as dpi_pick events.
func StartPick(group string) error {
	if err := beginStrategyCheck(&sitePicking); err != nil {
		return err
	}
	fail := func(err error) error {
		sitePicking.Store(false)
		return err
	}
	if err := pickAllowed(); err != nil {
		return fail(err)
	}
	m := Manifest()
	if len(m.Presets) == 0 {
		return fail(errors.New("the installed package has no strategies for sites"))
	}
	sets, sites := pickChoice(m)
	targets := pickTargets(m, sets, sites, voicePickWanted(sets))
	if len(targets) == 0 {
		return fail(errors.New("nothing to check: choose a set of sites or add a site to check"))
	}
	presets := make([]string, 0, len(m.Presets))
	for _, p := range m.Presets {
		if InPickGroup(p.Group, group) {
			presets = append(presets, p.ID)
		}
	}
	if len(presets) == 0 {
		return fail(errors.New("this group has no strategies to check"))
	}

	ctx, cancel := context.WithCancel(context.Background())
	sitePick.Lock()
	sitePick.st = PickState{Running: true, Steps: 1 + len(presets), Targets: targets, Rows: []PickRow{}, Working: []string{}}
	sitePick.cancel = cancel
	sitePick.Unlock()
	broadcastPick()
	go runPick(ctx, targets, presets, sets, sites)
	return nil
}

// PickAll is the group that stands for every strategy; "" is the built-in ones
// (no group), any other value a group of the package ("flowseal").
const PickAll = "*"

// InPickGroup reports whether a strategy of group g is in the picker's group.
func InPickGroup(g, group string) bool {
	return group == PickAll || g == group
}

// CancelPick stops a running check after the pass in progress; the bypass
// is put back as it was.
func CancelPick() {
	sitePick.Lock()
	c := sitePick.cancel
	sitePick.Unlock()
	if c != nil {
		c()
	}
}

func runPick(ctx context.Context, targets []PickTarget, presets, sets, sites []string) {
	giveBack := borrowEngine()
	pickSites.Lock()
	pickSites.on, pickSites.services, pickSites.own, pickSites.addrs = true, sets, sites, map[string]string{}
	pickSites.Unlock()
	defer func() {
		pickSites.Lock()
		pickSites.on, pickSites.services, pickSites.own, pickSites.bare, pickSites.addrs = false, nil, nil, false, nil
		pickSites.Unlock()
		giveBack()
		sitePick.Lock()
		sitePick.st.Running = false
		sitePick.st.Current = ""
		sitePick.st.Finished = time.Now().Unix()
		sitePick.cancel = nil
		sitePick.Unlock()
		sitePicking.Store(false)
		broadcastPick()
		announce()
	}()

	set := func(f func(s *PickState)) {
		sitePick.Lock()
		f(&sitePick.st)
		sitePick.Unlock()
		broadcastPick()
	}
	// stopped is asked after every pass, before it counts: the user has cancelled
	// the check, or something has come up meanwhile that it cannot run beside — a
	// tun session, whose tunnel its requests would have gone into.
	stopped := func() bool {
		if ctx.Err() != nil {
			set(func(s *PickState) { s.Cancelled = true })
			return true
		}
		if err := pickAllowed(); err != nil {
			set(func(s *PickState) { s.Error = err.Error() })
			Logf("warning", "DPI strategy check stopped: %v", err)
			return true
		}
		return false
	}

	// Discord's voice servers, if the voice is checked: asked for before the
	// baseline, while the bypass is still as it was — the list's own site may
	// need it.
	var voice []string
	for _, t := range targets {
		if t.Kind == voiceTargetKind {
			voice = discordVoiceServers(ctx)
			break
		}
	}

	// The baseline: which addresses are blocked at all. The VPN servers' bypass
	// goes on when it was running: a connection may be alive only thanks to it,
	// and opens new ones to its server all the time.
	if !startVPNHalfAlone() {
		stopLocked()
	}
	base := probeTargets(ctx, targets, voice)
	if stopped() {
		return
	}
	set(func(s *PickState) {
		row := scoreRow("", base, nil)
		s.Baseline = &row
		s.Step = 1
		for _, p := range base {
			if !p.OK {
				s.Blocked++
			}
		}
	})

	for _, id := range presets {
		set(func(s *PickState) { s.Current = id })
		row := PickRow{Preset: id}
		if err := startWith(id); err != nil {
			row.Error = err.Error()
		} else {
			select {
			case <-time.After(pickSettle):
			case <-ctx.Done():
			}
			if ctx.Err() == nil {
				row = scoreRow(id, probeTargets(ctx, targets, voice), base)
			}
		}
		if stopped() {
			return
		}
		set(func(s *PickState) {
			s.Rows = append(s.Rows, row)
			s.Step++
			s.Working, s.Best = rankPick(s.Rows, s.Blocked)
		})
	}
	st := PickStatus()
	Logf("info", "DPI preset check: %d of %d addresses blocked without the bypass; working presets: %v", st.Blocked, len(targets), st.Working)
}

// startVPNHalfAlone restarts the engine without the sites, for a check's pass
// without the bypass; false when it ran without the VPN servers' half anyway,
// or would not start like this. engineOp is held.
func startVPNHalfAlone() bool {
	if run := runNow(); !run.on || !run.vpn.any() {
		return false
	}
	bare := func(on bool) {
		pickSites.Lock()
		pickSites.bare = on
		pickSites.Unlock()
	}
	bare(true)
	defer bare(false)
	return startLocked() == nil
}

// scoreRow totals one pass. base is the baseline (nil for the baseline itself):
// Unblocked counts the addresses that opened now and did not without the bypass.
func scoreRow(preset string, probes []PickProbe, base []PickProbe) PickRow {
	row := PickRow{Preset: preset, Probes: probes}
	sum := 0
	for i, p := range probes {
		if !p.OK {
			continue
		}
		row.Passed++
		sum += p.Ms
		if base != nil && i < len(base) && !base[i].OK {
			row.Unblocked++
		}
	}
	if row.Passed > 0 {
		row.AvgMs = sum / row.Passed
	}
	return row
}

// rankPick says which presets work — they opened every address that is blocked
// without the bypass — and which is offered first: the most blocked addresses
// opened, then the most addresses in all (a preset should not break what works
// without it), then the fastest, then the bundle's order. No best when nothing
// is blocked or no preset opened anything blocked.
func rankPick(rows []PickRow, blocked int) (working []string, best string) {
	working = []string{}
	if blocked == 0 {
		return working, ""
	}
	bestAt := -1
	for i, r := range rows {
		if r.Error != "" {
			continue
		}
		if r.Unblocked == blocked {
			working = append(working, r.Preset)
		}
		if r.Unblocked == 0 {
			continue
		}
		if bestAt < 0 {
			bestAt = i
			continue
		}
		b := rows[bestAt]
		switch {
		case r.Unblocked != b.Unblocked:
			if r.Unblocked > b.Unblocked {
				bestAt = i
			}
		case r.Passed != b.Passed:
			if r.Passed > b.Passed {
				bestAt = i
			}
		case r.AvgMs < b.AvgMs:
			bestAt = i
		}
	}
	if bestAt >= 0 {
		best = rows[bestAt].Preset
	}
	return working, best
}

// probeTargets opens every address at once and waits for all of them; the
// voice target asks the voice servers given.
func probeTargets(ctx context.Context, targets []PickTarget, voice []string) []PickProbe {
	out := make([]PickProbe, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t PickTarget) {
			defer wg.Done()
			if t.Kind == voiceTargetKind {
				out[i] = probeVoice(ctx, voice)
				return
			}
			out[i] = probeSite(ctx, t.URL)
		}(i, t)
	}
	wg.Wait()
	return out
}

// dialSite is how a check reaches what it opens. The addresses come from the
// system's resolver, as they do for a browser — but not beside a VPN connection:
// the provider would read in them what is being checked. Then the resolver of
// the bypass's sites is asked, as for the sites themselves.
func dialSite(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: pickProbeTimeout}
	host, port, err := net.SplitHostPort(addr)
	if s := Session(); err != nil || net.ParseIP(host) != nil || !(s.Up || s.Coming) {
		return d.DialContext(ctx, network, addr)
	}
	pickSites.Lock()
	ip := pickSites.addrs[host]
	pickSites.Unlock()
	if ip == "" {
		ips, err := lookupAround(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, &net.DNSError{Err: fmt.Sprintf("no address: %v", err), Name: host}
		}
		ip = ips[0].String()
		pickSites.Lock()
		if pickSites.addrs != nil {
			pickSites.addrs[host] = ip
		}
		pickSites.Unlock()
	}
	return d.DialContext(ctx, network, net.JoinHostPort(ip, port))
}

// lookupAround asks the resolver of the bypass's sites, around the VPN. A
// variable for the tests.
var lookupAround = func(ctx context.Context, host string) ([]net.IP, error) {
	p, err := newDirectProber()
	if err != nil {
		return nil, err
	}
	return p.lookup(ctx, host)
}

// probeSite opens one address with a connection of its own — never a reused
// one, which would skip the handshake the bypass acts on — and straight out,
// not through any proxy.
var probeSite = func(ctx context.Context, rawURL string) PickProbe {
	ctx, cancel := context.WithTimeout(ctx, pickProbeTimeout)
	defer cancel()
	tr := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   pickProbeTimeout,
		ResponseHeaderTimeout: pickProbeTimeout,
		DialContext:           dialSite,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return PickProbe{Err: "other"}
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return PickProbe{Err: classifyProbeErr(err)}
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 2048)) //nolint:errcheck
	resp.Body.Close()
	return PickProbe{OK: true, Ms: int(time.Since(start).Milliseconds())}
}

// classifyProbeErr names how a request failed, in the words the window shows.
func classifyProbeErr(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) || (errors.As(err, &ne) && ne.Timeout()) {
		return "timeout"
	}
	s := strings.ToLower(err.Error())
	switch {
	// A connection cut during the handshake: RST ("reset", Windows' "forcibly
	// closed"), a close Windows reports as "aborted", or an early EOF — all ways
	// a DPI drops it.
	case errors.Is(err, syscall.ECONNRESET), strings.Contains(s, "reset"), strings.Contains(s, "forcibly closed"),
		strings.Contains(s, "aborted"), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), strings.Contains(s, "eof"):
		return "reset"
	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(s, "refused"):
		return "refused"
	case strings.Contains(s, "tls"), strings.Contains(s, "x509"), strings.Contains(s, "certificate"):
		return "tls"
	}
	return "other"
}

// UsePreset makes id the chosen preset and turns the bypass on with it — what
// the picker's "use" does. A running bypass restarts on it.
func UsePreset(id string) error {
	if err := strategyCheckRunning(); err != nil {
		return err
	}
	m := Manifest()
	if reconcilePreset(id, m) != id {
		return errors.New("the installed package has no such strategy")
	}
	old, now := Change(func(s *Settings) { s.Preset = id })
	if runNow().on && !now.SitesOff {
		AfterSettingsChange(old, now)
		return nil
	}
	// Off, or running for the VPN servers only: the sites' half comes on with it.
	return SetPart("sites", true)
}
