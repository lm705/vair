// Package dpi is the app's side of the DPI bypass (3.0.0): the switch, the
// strategies and their check, the VPN servers the bypass works on, and the
// backup route through the VPN. What it needs from the program is in host.go.
//
// The engine (winws2 on Windows, nfqws2 on Linux, under the helper) belongs to
// the connection that started it, so the app keeps ONE connection open for as
// long as the bypass is on: close it and the helper stops the engine. It is
// separate from the tunnel's connection and from the block-control one, because
// the bypass has its own life — on with a VPN, on without one, off while a
// tunnel runs.
//
// What a recipe does to a packet is the signed bundle's business and the beta's
// to judge; nothing here runs or inspects the engine's traffic. This is the
// switch, the bundle the engine runs, keeping the connection alive, and knowing
// — rather than assuming — whether the engine is still up.
package dpi

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vair/helper/api"
	"vair/helper/zapret"

	"vair/internal/enginecfg"

	"vair/internal/tunclient"

	"vair/internal/selfupdate"
)

var bypass struct {
	sync.Mutex
	h *tunclient.Client // the kept connection that owns the engine; nil when none
	// run is what the engine was started with; the zero value while it is not
	// running. Routing reads it: the sites it names leave around the VPN.
	run engineRun
	// held is the run a check of strategies has taken the engine from, and gives
	// it back to when it is over (borrowEngine); nil when none runs. What the bypass
	// sends around the VPN is read from it meanwhile (routedRunLocked).
	held *engineRun
	// lost is the run of an engine that stopped without being asked to, until the
	// bypass is turned off; one that runs again hides it (FallenSites). lostToVPN
	// is whether its sites go through the VPN: the fallback's switch at that
	// moment, or as set since. Kept here, not read from the settings, because
	// RoutedSig is asked under their lock.
	lost      engineRun
	lostToVPN bool
	// note says why the bypass is not running although it was turned on — the
	// engine stopped on its own, the service went away. Shown by the window in
	// place of a switch that silently went dark; cleared by the next start or
	// stop.
	note string
	// warn says that a change of settings could not be applied to the running
	// engine, which went on with what it had — the helper refused the new
	// selection (nothing chosen, say). Without it a switch in the panel simply
	// snapped back with no reason given. Cleared by the next start or stop.
	warn string
	// servers are the VPN servers kept out of interception, the latest last.
	// They outlive a connection on purpose: switching back to a server seen a
	// minute ago then needs no restart of the engine.
	servers []string
	// starting is open while the bypass comes up from off, or is about to with
	// the program: a connection or a test made meanwhile waits for it
	// (WaitStart). nil at any other time.
	starting chan struct{}
}

// dialEngine opens a connection to whoever runs the engine (dialHelper). A variable
// for the tests.
var dialEngine = dialHelper

// engineOp serialises whole operations — a start, a stop, a bundle update, a
// restart — each of which is several exchanges with the helper. dpi.Mutex only
// guards the fields.
var engineOp sync.Mutex

// engineRun is one run of the engine, as the app asked for it.
type engineRun struct {
	on       bool
	preset   string
	services []string
	own      []string // the user's own sites, as host names
	routed   []string // own plus the services' lists: what goes around the VPN
	// bySet is routed by where each site came from: a set's id, or ownSet
	// for the user's own — what the fallback to the VPN takes out set by set.
	bySet   map[string][]string
	sig     string   // a signature of routed, for a session to remember
	servers []string // the VPN servers this run keeps out of interception
	game    bool
	since   time.Time
	// vpn is the strategies of the VPN servers' bypass the engine runs, one
	// for each kind of server it has (none when it has no server); vpnWant the
	// ones it was started for, servers or not yet; vpnTargets how many servers
	// the engine has.
	vpn        vpnKinds
	vpnWant    vpnKinds
	vpnTargets int
}

// Info is what the window shows of the bypass: whether it runs, with what,
// and — when it does not although it was on — why.
type Info struct {
	Running bool `json:"running"`
	// Preset, Services, OwnDomains and Game are what the engine runs with, or,
	// while it is off, what a start would run with: the stored choice checked
	// against the installed sets, so the window never names a preset the engine
	// would not use.
	Preset     string   `json:"preset"`
	Services   []string `json:"services"`
	OwnDomains int      `json:"own_domains"`
	Game       bool     `json:"game"`
	// Routed is how many sites go around the VPN for the bypass while it runs.
	Routed        int    `json:"routed"`
	BundleVersion string `json:"bundle_version,omitempty"`
	// Conflict names another bypass tool that is why the engine is not running.
	Conflict string `json:"conflict,omitempty"`
	// Note says why the bypass stopped without being asked to.
	Note string `json:"note,omitempty"`
	// Warn says that the last change of settings was not applied, and why; the
	// engine is still running on the previous ones.
	Warn string `json:"warn,omitempty"`
	// Since is when the engine started, Unix seconds.
	Since int64 `json:"since,omitempty"`
	// VPNOn is the VPN servers' bypass switch; VPN the strategy it runs with,
	// or would; VPNTargets how many servers the running engine has; VPNNone
	// says the installed sets offer no strategy for it.
	VPNOn bool `json:"vpn_on,omitempty"`
	// SitesOn is the sites' half as chosen (SitesOff turned around): the
	// panel shows each half on while the engine runs with it.
	SitesOn    bool   `json:"sites_on"`
	VPN        string `json:"vpn,omitempty"`
	VPNTargets int    `json:"vpn_targets,omitempty"`
	VPNNone    bool   `json:"vpn_none,omitempty"`
	// VPNQUIC and VPNWireGuard are the strategies for the UDP servers the
	// engine runs with, or would ("" for a kind left off); the None fields say
	// the installed sets offer no strategy of that kind.
	VPNQUIC          string `json:"vpn_quic,omitempty"`
	VPNWireGuard     string `json:"vpn_wireguard,omitempty"`
	VPNQUICNone      bool   `json:"vpn_quic_none,omitempty"`
	VPNWireGuardNone bool   `json:"vpn_wireguard_none,omitempty"`
	// TCPTimestamps: the helper turned the machine's TCP timestamps on for the
	// running preset, which fools the DPI with them, and turns them off when the
	// bypass stops. False when they were on already, or the preset does not use
	// them.
	TCPTimestamps bool `json:"tcp_timestamps,omitempty"`
	// Fallback is the fallback-to-the-VPN switch; FallbackVia the sets it has
	// sent through the VPN (a set's id, or "*own" for the user's own sites);
	// FallbackChecked when it last checked, Unix seconds; FallbackNote why it
	// cannot check now (a fixed phrase), empty when it can.
	Fallback        bool     `json:"fallback,omitempty"`
	FallbackVia     []string `json:"fallback_via,omitempty"`
	FallbackChecked int64    `json:"fallback_checked,omitempty"`
	FallbackNote    string   `json:"fallback_note,omitempty"`
}

// Update is the outcome of a check for newer sets.
type Update struct {
	Version string `json:"version"` // what is installed after the check
	Updated bool   `json:"updated"` // false when it already was the newest
}

// helperClient returns the kept DPI connection, dialling one if there is none or
// the last has gone. The connection is deliberately long-lived: it is the lease
// the helper reads to know the bypass still has an owner.
func helperClient() (*tunclient.Client, error) {
	bypass.Lock()
	defer bypass.Unlock()
	if bypass.h != nil {
		select {
		case <-bypass.h.Done():
			bypass.h = nil
		default:
			return bypass.h, nil
		}
	}
	h, err := dialEngine()
	if err != nil {
		return nil, err
	}
	bypass.h = h
	go watchConn(h)
	return h, nil
}

// errConnLost is why the bypass is not running once the kept connection has
// ended without having been closed here: the helper stops the engine with it.
var errConnLost = errors.New("the connection to the Vair service was lost, and the bypass stopped with it")

// watchConn waits for the kept connection to end. When it ends without
// having been closed here, its owner is gone and the engine with it, and the
// window must stop showing the bypass as on.
func watchConn(h *tunclient.Client) {
	<-h.Done()
	engineLost(h, errConnLost.Error())
}

// comingUp says that the bypass is coming up from off. The function it
// returns says that this is over, whichever way it went.
func comingUp() (over func()) {
	ch := make(chan struct{})
	bypass.Lock()
	bypass.starting = ch
	bypass.Unlock()
	return sync.OnceFunc(func() {
		bypass.Lock()
		if bypass.starting == ch {
			bypass.starting = nil
		}
		bypass.Unlock()
		close(ch)
	})
}

// startWait is how long a connection or a test waits for a bypass that is
// coming up. The engine alone takes some four seconds to be called started.
const startWait = 15 * time.Second

// WaitStart waits while the bypass is coming up. A connection made before
// that is over goes out without it: its server's handshake unchanged, the
// bypass's sites written into the routes of the VPN — so with the bypass and the
// last connection both set to come up with the program, every launch ended in a
// connection asking to be made again.
func WaitStart(ctx context.Context) {
	bypass.Lock()
	ch := bypass.starting
	bypass.Unlock()
	if ch == nil {
		return
	}
	t := time.NewTimer(startWait)
	defer t.Stop()
	select {
	case <-ch:
	case <-ctx.Done():
	case <-t.C:
	}
}

// launchOver ends the coming up that ExpectAtLaunch announced; nil when
// there was none.
var launchOver func()

// ExpectAtLaunch announces the start of StartAtLaunch, which comes
// once the engines are unpacked: the last session is brought back before that,
// and has to know that the bypass is on its way.
func ExpectAtLaunch() {
	if Load().StartWithApp {
		launchOver = comingUp()
	}
}

// CloseClient drops the connection, which tells the helper to stop the
// engine. Used when the bypass is turned off and at shutdown.
func CloseClient() {
	bypass.Lock()
	h := bypass.h
	bypass.h = nil
	bypass.Unlock()
	if h != nil {
		h.Close()
	}
}

// strategyCheckRunning is why the bypass is not to be touched now: a check of
// strategies has the engine, for minutes, and puts it back when it is over. nil
// when none runs.
func strategyCheckRunning() error {
	if sitePicking.Load() {
		return errors.New("the strategies for sites are being checked — wait for the check to finish, or cancel it")
	}
	return VPNCheckRunning()
}

// VPNCheckRunning is strategyCheckRunning for the VPN servers' strategies alone:
// the engine is on another of them every half a minute, or on none, so a test of
// a server would measure that.
func VPNCheckRunning() error {
	if vpnPicking.Load() {
		return errors.New("the strategies for the VPN servers are being checked — wait for the check to finish, or cancel it")
	}
	return nil
}

// strategyCheckGate lets one check begin at a time.
var strategyCheckGate sync.Mutex

// beginStrategyCheck makes flag's check (sitePicking, vpnPicking) the one
// that runs, or says why it cannot be: they share the engine.
func beginStrategyCheck(flag *atomic.Bool) error {
	strategyCheckGate.Lock()
	defer strategyCheckGate.Unlock()
	if err := strategyCheckRunning(); err != nil {
		return err
	}
	flag.Store(true)
	return nil
}

// borrowEngine takes the engine for a check of strategies. engineOp is held until
// giveBack, which puts the bypass back as it was: on the chosen strategies, or
// off.
func borrowEngine() (giveBack func()) {
	engineOp.Lock()
	bypass.Lock()
	was := bypass.run
	bypass.held = &was
	bypass.Unlock()
	return func() {
		var err error
		if was.on {
			err = startLocked()
		}
		if !was.on || err != nil {
			// Refused, the engine is still on the strategy tried last.
			stopLocked()
		}
		toVPN := fallbackOn()
		bypass.Lock()
		bypass.held = nil
		if err != nil {
			bypass.lost, bypass.lostToVPN = was, toVPN
			bypass.note = "the bypass could not be restarted: " + err.Error()
		}
		bypass.Unlock()
		engineOp.Unlock()
		if err != nil {
			Logf("warning", "DPI bypass: it did not come back on after the check of strategies: %v", err)
			fallbackEngineLost(was)
		}
	}
}

// routedRunLocked is the run that says which sites leave around the VPN. During
// a check of strategies it is the one the check gives the engine back to: a
// connection made then would otherwise get routes for the sites being checked,
// and a live one was told to reconnect at every strategy. dpi is held.
func routedRunLocked() engineRun {
	if bypass.held != nil {
		return *bypass.held
	}
	return bypass.run
}

// SetEnabled turns the bypass on or off. Whether it is on is the engine's to
// say, never a stored switch: that would outlive the program, and the engine
// does not.
func SetEnabled(on bool) error {
	if err := strategyCheckRunning(); err != nil {
		return err
	}
	engineOp.Lock()
	defer engineOp.Unlock()
	defer announce()
	if !on {
		stopLocked()
		return nil
	}
	defer comingUp()()
	ensureAHalf()
	if err := startLocked(); err != nil {
		syncAfterFailure()
		return err
	}
	return nil
}

// ensureAHalf turns the sites' half on when neither half is: the bypass is
// being turned on as a whole (the dpi control, a launch), and it was last
// turned off half by half — so nothing says which to bring back, and the
// sites are what it was before it had halves.
func ensureAHalf() {
	if s := Load(); s.VPN || !s.SitesOff {
		return
	}
	Change(func(s *Settings) { s.SitesOff = false })
}

// SetPart turns one half of the bypass on or off — "sites" or "vpn" — the
// way the DPI panel shows them: each on while the engine runs with it. The
// engine runs while either is on. Turning one on while the engine is off starts
// it with that half alone (the other one shows off, so it stays off); turning
// off the last one stops it, and the halves keep what was on, which is what the
// dpi control in the main window brings back.
func SetPart(part string, on bool) error {
	if part != "sites" && part != "vpn" {
		return fmt.Errorf("no such part of the bypass: %q", part)
	}
	if err := strategyCheckRunning(); err != nil {
		return err
	}
	engineOp.Lock()
	defer engineOp.Unlock()
	defer announce()
	bypass.Lock()
	running := bypass.run.on
	bypass.Unlock()

	stored := Load()
	oldSites, oldVPN := !stored.SitesOff, stored.VPN
	sites, vpn := oldSites, oldVPN
	if !running {
		sites, vpn = false, false
	}
	if part == "sites" {
		sites = on
	} else {
		vpn = on
	}

	if !sites && !vpn {
		// The last half off: the bypass stops, the halves stay as they were.
		stopLocked()
		return nil
	}
	if !running {
		defer comingUp()()
	}
	write := func(sites, vpn bool) {
		Change(func(s *Settings) { s.SitesOff, s.VPN = !sites, vpn })
	}
	write(sites, vpn)
	if err := startLocked(); err != nil {
		syncAfterFailure()
		// Put the halves back: a refused restart leaves the engine running on
		// what it had, and the switches must show that — not the change that
		// did not happen; with nothing running, the dpi control must not bring
		// back the half that could not start.
		write(oldSites, oldVPN)
		return err
	}
	return nil
}

// startPlan is the selection a start runs with.
type startPlan struct {
	preset   string
	services []string
	own      []string
	subnets  []string // the chosen IP sets the sets still define
	game     bool
}

// planStart turns the stored choice into what the engine can be started with on
// the sets m describes: a preset the sets still have, the services they still
// define (the defaults when the user never chose), the user's sites as bare
// host names, and the game filter only where the preset has a game section.
func planStart(m api.DPIManifest) startPlan {
	p, over := planSelection(m)
	pickSites.Lock()
	bare := pickSites.bare
	pickSites.Unlock()
	if bare || (!over && Load().SitesOff) {
		// The sites' half is off: the engine has the VPN servers only.
		p.services, p.own, p.subnets, p.game = []string{}, nil, nil, false
	}
	return p
}

// planSelection is planStart before the sites' switch: the sites as chosen,
// which the panel shows whether that half is on or not — or, during a pass of
// the preset picker (over), the sites it checks.
func planSelection(m api.DPIManifest) (startPlan, bool) {
	chosen := Load()
	p := startPlan{
		preset:   reconcilePreset(chosen.Preset, m),
		services: reconcileServices(chosen.Services, m),
		own:      cleanHosts(chosen.Domains),
	}
	pickSites.Lock()
	over := pickSites.on
	if over {
		// A pass of the preset picker: the sites it checks, whatever the bypass
		// works on (pick.go).
		p.services = reconcileServices(append([]string{}, pickSites.services...), m)
		if p.services == nil {
			p.services = []string{}
		}
		p.own = append([]string(nil), pickSites.own...)
	}
	pickSites.Unlock()
	if p.services == nil {
		// Never chosen, or every saved id was from older sets: the defaults, so the
		// bypass covers a sensible set out of the box. An explicit empty list (the
		// user turned everything off) stays empty.
		p.services = defaultServiceIDs(m)
	}
	for _, id := range chosen.Subnets {
		for _, it := range m.Subnets {
			if it.ID == id {
				p.subnets = append(p.subnets, id)
			}
		}
	}
	for _, it := range m.Presets {
		if it.ID == p.preset {
			p.game = chosen.GameFilter && it.Game
		}
	}
	return p, over
}

// cleanHosts reads the user's own sites the way the routing lists are read — a
// pasted address, a port, "*.", a name in another script all come down to the
// host — and keeps the ones that are host names. An entry of another kind (an
// address, an expression) is left out: the engine's list takes names only, and
// one stray entry used to make the helper refuse the whole start.
func cleanHosts(domains []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range domains {
		if strings.TrimSpace(d) == "" {
			continue
		}
		m, err := enginecfg.ParseRule(d)
		if err != nil || m.Key != "domain_suffix" || seen[m.Value] || !strings.Contains(m.Value, ".") {
			if err != nil || m.Key != "domain_suffix" {
				Logf("warning", "DPI bypass: %q is not a site name and is left out", d)
			}
			continue
		}
		seen[m.Value] = true
		out = append(out, m.Value)
	}
	return out
}

// startLocked stages the sets if the helper's are missing or older, then
// starts the engine on the planned selection. engineOp is held.
func startLocked() error { return startWith("") }

// startWith is startLocked on a given preset instead of the chosen one —
// the user's sites and options otherwise. The preset picker tries each in turn
// this way. "" means the chosen one. engineOp is held.
func startWith(presetOverride string) error {
	h, err := helperClient()
	if err != nil {
		return err
	}
	if err := ensureBundleStaged(h); err != nil {
		return err
	}
	// Planned against what the helper has staged NOW — after the staging above —
	// because that is what it will run; the window's own view (Manifest) may
	// be a step ahead of it.
	m, err := h.DPIManifest()
	if err != nil {
		return err
	}
	plan := planStart(m)
	if presetOverride != "" {
		plan.preset = reconcilePreset(presetOverride, m)
		if plan.preset != presetOverride {
			return fmt.Errorf("the installed DPI sets have no preset %q", presetOverride)
		}
		game := Load().GameFilter
		plan.game = false
		for _, it := range m.Presets {
			if it.ID == plan.preset {
				plan.game = game && it.Game
			}
		}
	}
	if plan.preset == "" {
		return errors.New("the installed DPI sets have no preset")
	}
	servers := excludedServers()
	vpn, vpnWant, vpnGen := planVPNRequest(m)
	if vpn == nil && len(plan.services) == 0 && len(plan.own) == 0 && len(plan.subnets) == 0 {
		if s := Load(); s.VPN {
			if s.SitesOff {
				return errors.New("the bypass for the VPN servers has no server yet — connect, or open a tab with configurations it works on")
			}
			return errors.New("there is nothing to bypass yet: no sites are chosen, and no VPN server is known — connect, or test the list")
		}
	}
	if _, err := h.DPIStart(plan.preset, plan.services, plan.own, plan.subnets, plan.game, servers, vpn); err != nil {
		return err
	}
	// The sites of the chosen services, for routing: they leave around the VPN,
	// where the engine can act on them. Without the lists the bypass still runs,
	// it just has only the user's own sites to work on while a VPN is up.
	routed, warn := append([]string(nil), plan.own...), ""
	bySet := map[string][]string{}
	if len(plan.own) > 0 {
		bySet[ownSet] = append([]string(nil), plan.own...)
	}
	if len(plan.services) > 0 {
		lists, lerr := h.DPILists(plan.services)
		if lerr != nil {
			Logf("warning", "DPI bypass: the lists of the chosen sets could not be read (%v) — their sites stay in the VPN", lerr)
			warn = "while a VPN is connected the chosen sets go through it, because their lists could not be read: " + lerr.Error()
		}
		seen := map[string]bool{}
		for _, d := range routed {
			seen[d] = true
		}
		for _, id := range plan.services {
			bySet[id] = append([]string(nil), lists[id]...)
			for _, d := range lists[id] {
				if !seen[d] {
					seen[d] = true
					routed = append(routed, d)
				}
			}
		}
	}
	bypass.Lock()
	if bypass.h != h {
		// It ended after the engine had started: the engine is down again.
		bypass.Unlock()
		return errConnLost
	}
	bypass.run = engineRun{on: true, preset: plan.preset, services: plan.services, own: plan.own,
		routed: routed, bySet: bySet, sig: listSignature(routed), servers: servers, game: plan.game, since: time.Now(),
		vpnWant: vpnWant}
	var sent []api.DPIVPNTarget
	if vpn != nil {
		bypass.run.vpn = vpnKinds{TLS: vpn.Strategy, QUIC: vpn.QUIC, WireGuard: vpn.WireGuard}
		bypass.run.vpnTargets, sent = len(vpn.Targets), vpn.Targets
	}
	setVPNSent(sent)
	bypass.note, bypass.warn = "", warn
	bypass.Unlock()
	if vpn != nil {
		markVPNApplied(vpnGen)
	}
	return nil
}

// syncAfterFailure brings the app's view back in line after a start that
// failed. A first start leaves nothing running; a restart may have left the
// previous engine up (the helper refused the request) or down (the new one would
// not start) — the helper is asked which.
func syncAfterFailure() {
	bypass.Lock()
	h := bypass.h
	bypass.Unlock()
	running := false
	if h != nil {
		if st, err := h.DPIStatus(); err == nil {
			running = st.Running
		}
	}
	if running {
		return // the previous run is still up, with what it was started with
	}
	toVPN := fallbackOn()
	bypass.Lock()
	was := bypass.run
	bypass.run = engineRun{}
	if was.on {
		bypass.lost, bypass.lostToVPN = was, toVPN
	}
	bypass.Unlock()
	CloseClient()
	if was.on {
		fallbackEngineLost(was)
	}
}

// reconcilePreset keeps the stored preset if the bundle still offers it, else
// falls back to the first preset the bundle has (empty only when it has none) —
// so a preset saved against an older bundle does not block the start.
func reconcilePreset(preset string, m api.DPIManifest) string {
	for _, p := range m.Presets {
		if p.ID == preset {
			return preset
		}
	}
	if len(m.Presets) > 0 {
		return m.Presets[0].ID
	}
	return ""
}

// reconcileServices drops service ids the bundle no longer offers. A stored
// selection that is now entirely stale becomes nil, so the caller substitutes the
// bundle default instead of starting with an empty hostlist; a genuine empty
// choice (one the user cleared) stays empty, which the helper refuses.
func reconcileServices(services []string, m api.DPIManifest) []string {
	if services == nil {
		return nil
	}
	valid := make([]string, 0, len(services))
	for _, s := range services {
		for _, ms := range m.Services {
			if ms.ID == s {
				valid = append(valid, s)
				break
			}
		}
	}
	if len(valid) == 0 && len(services) > 0 {
		return nil
	}
	return valid
}

// defaultServiceIDs are the services the sets mark default — what a fresh
// install turns on before the user has chosen anything, so the bypass is not
// empty out of the box.
func defaultServiceIDs(m api.DPIManifest) []string {
	var ids []string
	for _, s := range m.Services {
		if s.Default {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// stopLocked stops the engine. The connection is dropped so the helper does
// not keep the bypass owned by a connection with nothing to drive. engineOp is held.
func stopLocked() {
	bypass.Lock()
	h := bypass.h
	bypass.run = engineRun{}
	if bypass.held == nil { // a check of strategies stops only its own
		bypass.lost = engineRun{}
	}
	bypass.note, bypass.warn = "", ""
	bypass.Unlock()
	if h != nil {
		h.DPIStop() //nolint:errcheck — closing the connection stops it regardless
	}
	CloseClient()
}

// engineLost records that the engine h owns is gone without having been
// asked to stop — the helper said so, or the connection ended — and tells the
// window. The switch used to go on showing "on", and the sites it names went on
// being routed around the VPN for a bypass that was no longer there. Nothing
// happens when h is not the kept connection any more: what is lost then is an
// engine the app has already replaced or stopped.
func engineLost(h *tunclient.Client, why string) {
	toVPN := fallbackOn()
	bypass.Lock()
	if h == nil || bypass.h != h {
		bypass.Unlock()
		return
	}
	select {
	case <-h.Done():
		bypass.h = nil
	default:
	}
	was := bypass.run
	bypass.run = engineRun{}
	// A check of strategies puts the bypass back itself when it is over.
	checking := bypass.held != nil
	if was.on {
		bypass.note = why
		if !checking {
			bypass.lost, bypass.lostToVPN = was, toVPN
		}
	}
	bypass.Unlock()
	if !was.on {
		return
	}
	Logf("error", "DPI bypass stopped: %s", why)
	if !checking {
		fallbackEngineLost(was)
	}
	announce()
}

// recheckQueued coalesces the questions of Recheck.
var recheckQueued atomic.Bool

// Recheck asks the helper whether the engine the app believes is up really
// is, after a sign that it is not: a status that said so, or the helper's word
// that it has given up on it. Neither is an answer by itself. Both may be about
// an engine that was being replaced at that moment — a restart, new sets — and
// arrive once the new one runs; taken at their word they showed the bypass as
// off while it worked, and sent its sites back into the VPN. So the question is
// asked again between operations, when nothing is being replaced.
func Recheck() {
	if !recheckQueued.CompareAndSwap(false, true) {
		return
	}
	engineOp.Lock()
	defer engineOp.Unlock()
	recheckQueued.Store(false)
	bypass.Lock()
	h, on := bypass.h, bypass.run.on
	bypass.Unlock()
	if h == nil || !on {
		return
	}
	st, err := h.DPIStatus()
	if err != nil || st.Running {
		return // a connection that ended is watchConn's
	}
	why := "the DPI engine stopped on its own and was not restarted — the log has its last lines"
	if st.Conflict != "" {
		why = "another DPI-bypass tool is running (" + st.Conflict + ") — close it and turn the bypass on again"
	}
	engineLost(h, why)
}

// announce tells every window what the bypass is doing now.
func announce() {
	Emit("dpi_update", Status())
}

// Status is what the window reads: whether the engine runs and with what,
// the installed sets' version, a conflicting tool, and why it stopped if it did.
// It uses the kept connection when there is one, and a throwaway query otherwise
// so the answer does not depend on the bypass being on.
func Status() Info {
	bypass.Lock()
	h, run, note, warn := bypass.h, bypass.run, bypass.note, bypass.warn
	bypass.Unlock()

	var st api.DPIState
	asked := false
	if h != nil {
		if s, err := h.DPIStatus(); err == nil {
			st, asked = s, true
		}
	}
	if !asked {
		if tmp, err := dialEngine(); err == nil {
			if s, err := tmp.DPIStatus(); err == nil {
				st = s
			}
			tmp.Close()
		}
	}
	info := Info{BundleVersion: st.BundleVersion, Conflict: st.Conflict, Note: note, Warn: warn}
	if run.on && asked && !st.Running {
		// The helper does not run what the app believes is up. Asked again when no
		// operation is under way; the window hears of it if it is so.
		go Recheck()
	}
	m := Manifest()
	chosen := Load()
	info.VPNOn, info.SitesOn = chosen.VPN, !chosen.SitesOff
	info.VPN = reconcileVPNStrategy(chosen.VPNStrategy, m)
	info.VPNNone = info.VPN == ""
	if chosen.VPNQUIC != "" {
		info.VPNQUIC = vpnStrategyOfKind(chosen.VPNQUIC, m, api.VPNProtoQUIC)
	}
	if chosen.VPNWireGuard != "" {
		info.VPNWireGuard = vpnStrategyOfKind(chosen.VPNWireGuard, m, api.VPNProtoWireGuard)
	}
	info.VPNQUICNone = vpnStrategyOfKind("", m, api.VPNProtoQUIC) == ""
	info.VPNWireGuardNone = vpnStrategyOfKind("", m, api.VPNProtoWireGuard) == ""
	if run.on {
		info.Running = true
		info.Preset, info.Services, info.Game = run.preset, run.services, run.game
		info.OwnDomains, info.Routed = len(run.own), len(run.routed)
		info.Since = run.since.Unix()
		info.TCPTimestamps = st.Running && st.TCPTimestamps
		if run.vpn.any() {
			info.VPNTargets = run.vpnTargets
			if run.vpn.TLS != "" {
				info.VPN = run.vpn.TLS
			}
			if run.vpn.QUIC != "" {
				info.VPNQUIC = run.vpn.QUIC
			}
			if run.vpn.WireGuard != "" {
				info.VPNWireGuard = run.vpn.WireGuard
			}
		}
	} else {
		plan := planStart(m)
		info.Preset, info.Services, info.Game = plan.preset, plan.services, plan.game
		info.OwnDomains = len(plan.own)
	}
	if !run.on || len(run.services)+len(run.own) == 0 {
		// The sites' half is not running: the panel still shows what it would
		// work on, so turning it on is not a surprise.
		sel, _ := planSelection(m)
		info.Services, info.OwnDomains, info.Game = sel.services, len(sel.own), sel.game
	}
	if info.Services == nil {
		info.Services = []string{}
	}
	info.Fallback = fallbackOn()
	if info.Fallback {
		info.FallbackVia, info.FallbackChecked, info.FallbackNote = fallbackState()
	}
	return info
}

// RoutedSites are the sites that leave around the VPN while the bypass
// runs — the user's own and those of the chosen sets — and nil while it does
// not, whatever the settings say: a site sent direct for a bypass that is not
// there is simply a site sent direct.
//
// A set the fallback to the VPN has taken out (fallback.go) is not among
// them: its sites are FallenSites until the bypass opens them again.
func RoutedSites() []string {
	run := runNow()
	if !run.on {
		return nil
	}
	return withoutFallenSets(append([]string(nil), run.routed...), run.bySet, fallbackVia())
}

// RoutedSig is a short signature of what the bypass routes around the VPN —
// empty while it is off — for a session to remember what it was built with: the
// routes are written when a connection starts, so turning the bypass on or off,
// or changing its sites, reaches a live connection only when it reconnects. The
// sites the fallback has sent through the VPN are part of it.
func RoutedSig() string {
	if fallen := FallenSites(); len(fallen) > 0 {
		return listSignature(RoutedSites()) + "/" + listSignature(fallen)
	}
	if run := runNow(); run.on {
		return run.sig
	}
	return ""
}

// runNow is a copy of what the bypass runs with, or comes back to after a
// check of strategies (the slices are shared, and never written after a start).
func runNow() engineRun {
	bypass.Lock()
	defer bypass.Unlock()
	return routedRunLocked()
}

// listSignature is a short, order-sensitive signature of a list.
func listSignature(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	h := fnv.New64a()
	for _, x := range xs {
		h.Write([]byte(x)) //nolint:errcheck
		h.Write([]byte{0}) //nolint:errcheck
	}
	return strconv.FormatUint(h.Sum64(), 16)
}

// Manifest is what the UI reads for its preset and service pickers. It shows
// the newer of what the helper has staged and what ships embedded in this build:
// a fresh install has staged nothing (embedded wins), and a build newer than the
// bundle a previous install left staged must offer its new presets at once, not
// only after DPI is turned on — which is what re-stages it. The staged bundle
// wins when it is the same or newer (one fetched from the signed channel). Empty
// only when there is neither.
func Manifest() api.DPIManifest {
	helperM := manifestFromHelper()
	embedded := embeddedManifest()
	if embeddedBundleWanted(helperM.Version, embedded.Version) {
		return embedded
	}
	if helperM.Version != "" || len(helperM.Presets) > 0 {
		return helperM
	}
	return embedded
}

// manifestFromHelper asks the helper what it has staged, over the kept
// connection when the bypass is on and a throwaway query otherwise. Zero when
// the helper has no bundle or is unreachable.
func manifestFromHelper() api.DPIManifest {
	bypass.Lock()
	h := bypass.h
	bypass.Unlock()
	if h != nil {
		if m, err := h.DPIManifest(); err == nil {
			return m
		}
	}
	tmp, err := dialEngine()
	if err != nil {
		return api.DPIManifest{}
	}
	defer tmp.Close()
	m, err := tmp.DPIManifest()
	if err != nil {
		return api.DPIManifest{}
	}
	return m
}

// embeddedManifest reads the presets and sets the embedded bundle offers,
// for the UI, without going through the helper. These are our own compiled-in
// bytes, so they are parsed for display without re-verifying — the helper still
// verifies the signature before it stages or runs anything from them.
func embeddedManifest() api.DPIManifest {
	if len(embeddedBundle.manifest) == 0 {
		return api.DPIManifest{}
	}
	var m struct {
		Version string `json:"version"`
		Presets []struct {
			ID    string            `json:"id"`
			Name  map[string]string `json:"name"`
			Game  bool              `json:"game"`
			Group string            `json:"group"`
			IPSet bool              `json:"ipset"`
		} `json:"presets"`
		Services []struct {
			ID      string            `json:"id"`
			Name    map[string]string `json:"name"`
			Default bool              `json:"default"`
			Check   []string          `json:"check"`
		} `json:"services"`
		Subnets []struct {
			ID   string            `json:"id"`
			Name map[string]string `json:"name"`
		} `json:"subnets"`
		VPN []struct {
			ID    string            `json:"id"`
			Name  map[string]string `json:"name"`
			Group string            `json:"group"`
			Kind  string            `json:"kind"`
		} `json:"vpn"`
	}
	if err := json.Unmarshal(embeddedBundle.manifest, &m); err != nil {
		return api.DPIManifest{}
	}
	out := api.DPIManifest{Version: m.Version}
	for _, p := range m.Presets {
		out.Presets = append(out.Presets, api.DPIItem{ID: p.ID, Name: p.Name, Game: p.Game, Group: p.Group, IPSet: p.IPSet})
	}
	for _, s := range m.Services {
		out.Services = append(out.Services, api.DPIItem{ID: s.ID, Name: s.Name, Default: s.Default, Check: s.Check})
	}
	for _, s := range m.Subnets {
		out.Subnets = append(out.Subnets, api.DPIItem{ID: s.ID, Name: s.Name})
	}
	for _, v := range m.VPN {
		out.VPN = append(out.VPN, api.DPIItem{ID: v.ID, Name: v.Name, Group: v.Group, Kind: v.Kind})
	}
	return out
}

// embeddedBundle is the bundle compiled into this build, set once at startup
// by the Windows embedding seam. It is staged with the helper when the helper
// has none, so the DPI engine works offline on a fresh install; the signed
// channel is the fallback and the source of updates. Written at init, before
// any goroutine reads it, so it needs no lock.
var embeddedBundle struct {
	manifest, sig, archive []byte
}

// SetEmbeddedBundle records the bundle that ships inside Vair. A build with
// no embedded bundle never calls it and the fields stay nil.
func SetEmbeddedBundle(manifest, sig, archive []byte) {
	embeddedBundle.manifest = manifest
	embeddedBundle.sig = sig
	embeddedBundle.archive = archive
}

// StartAtLaunch brings the bypass up at startup when the user asked for
// it to run from launch. Errors are logged, not surfaced: a launch is not where
// a modal belongs, and the main window's dpi control shows the real state.
func StartAtLaunch() {
	if launchOver == nil {
		return
	}
	defer launchOver()
	ensureAHalf()
	engineOp.Lock()
	err := startLocked()
	if err != nil {
		syncAfterFailure()
	}
	engineOp.Unlock()
	if err != nil {
		Logf("warning", "DPI bypass did not start at launch: %v", err)
		bypass.Lock()
		bypass.note = "the bypass did not start with Vair: " + err.Error()
		bypass.Unlock()
	}
	// The window read the state while this was still starting: tell it again.
	announce()
}

// ── restarts ─────────────────────────────────────────────────────────────────

// restartQueued coalesces restarts: a second request while one is waiting
// adds nothing, since the waiting one reads the settings when it runs.
var restartQueued atomic.Bool

// queueRestart restarts a running engine on the current settings and server
// list, in the background. Nothing happens when the bypass is off.
func queueRestart(why string) {
	bypass.Lock()
	on := bypass.run.on
	bypass.Unlock()
	if !on || !restartQueued.CompareAndSwap(false, true) {
		return
	}
	go func() {
		engineOp.Lock()
		defer engineOp.Unlock()
		restartQueued.Store(false)
		bypass.Lock()
		on := bypass.run.on
		bypass.Unlock()
		if !on {
			return // turned off while this waited
		}
		Logf("info", "DPI bypass: restarting the engine (%s)", why)
		if err := startLocked(); err != nil {
			Logf("warning", "DPI bypass: the restart was refused: %v", err)
			syncAfterFailure()
			bypass.Lock()
			if bypass.run.on {
				bypass.warn = "the change was not applied: " + err.Error()
			} else {
				bypass.note = "the bypass could not be restarted: " + err.Error()
			}
			bypass.Unlock()
		}
		announce()
	}()
}

// AfterSettingsChange applies a changed preset, selection or game filter to
// a running engine: it is restarted on the new choice. These settings used to
// wait for the next time the bypass was turned on, which made "try another
// preset" a three-step affair.
func AfterSettingsChange(old, now Settings) {
	if old.Fallback != now.Fallback {
		fallbackSwitched(now.Fallback)
	}
	if old.sameEngine(now) {
		return
	}
	if runNow().on {
		queueRestart("the bypass settings changed")
	} else {
		announce() // the would-be selection the window shows has changed
	}
}

// ── the VPN servers ──────────────────────────────────────────────────────────

// serversKept bounds the list of servers kept out of interception — what one
// dpi_start may carry.
const serversKept = api.MaxServerIPs

// NoteServers records the addresses a VPN connection dials, so the engine
// keeps them out of interception. winws2 captures by port before any profile is
// consulted, so a server on 443 would otherwise have every packet of the tunnel
// pass through the bypass engine — slower, for traffic it has no business with.
// The exclusion is part of the engine's start, so a server it has not seen yet
// means a restart; one seen recently does not.
func NoteServers(ips ...string) {
	var fresh []string
	bypass.Lock()
	for _, ip := range ips {
		p := net.ParseIP(strings.TrimSpace(ip))
		if p == nil || p.IsLoopback() || p.IsUnspecified() {
			continue
		}
		s := p.String()
		// Move to the end: the list is ordered by recency.
		kept := bypass.servers[:0:0]
		for _, have := range bypass.servers {
			if have != s {
				kept = append(kept, have)
			}
		}
		bypass.servers = append(kept, s)
		if !slices.Contains(bypass.run.servers, s) && !(bypass.run.vpn.any() && vpnTargetSent(s)) {
			fresh = append(fresh, s)
		}
	}
	if n := len(bypass.servers); n > serversKept {
		bypass.servers = append([]string(nil), bypass.servers[n-serversKept:]...)
	}
	on := bypass.run.on
	bypass.Unlock()
	if on && len(fresh) > 0 {
		queueRestart("a VPN server to keep out of interception")
	}
}

// excludedServers are the VPN servers a start keeps out of interception.
func excludedServers() []string {
	bypass.Lock()
	defer bypass.Unlock()
	return append([]string(nil), bypass.servers...)
}

// ── the signed bundle channel ────────────────────────────────────────────────

// manifestURLs are where zapret.json is published, mirrored like the update
// manifest. The signature travels beside it (".sig"); the helper verifies both
// the manifest and the archive, so the app only has to deliver the bytes.
var manifestURLs = []string{
	"https://raw.githubusercontent.com/lm705/vair/main/zapret.json",
	"https://raw.githack.com/lm705/vair/main/zapret.json",
}

// ensureBundleStaged makes sure the helper has a bundle to run. If it already
// has one, nothing is staged. Otherwise the bundle that ships inside Vair is
// staged first — it needs no network and is what a fresh install runs — and the
// signed channel is the fallback for a build that carries none. The helper
// verifies the signature either way before it unpacks.
func ensureBundleStaged(h *tunclient.Client) error {
	staged := ""
	if st, err := h.DPIStatus(); err == nil {
		staged = st.BundleVersion
	}
	embedded := embeddedManifest().Version
	// Stage the embedded bundle when the helper has none, OR when the one it has
	// is older than the one shipped inside this build. Skipping on any bundle at
	// all let a bundle from an earlier install keep hiding this build's presets,
	// services and — the bug that surfaced — their default flags, so DPI started
	// with nothing selected.
	if !embeddedBundleWanted(staged, embedded) {
		return nil
	}
	if len(embeddedBundle.manifest) > 0 {
		if _, err := h.PutDPIBundle(embeddedBundle.manifest, string(embeddedBundle.sig), embeddedBundle.archive); err == nil {
			return nil
		}
		// The embedded bundle would not stage (an older helper, say); the channel
		// is still worth a try before giving up.
	}
	if staged != "" {
		// An older bundle is better than none: keep it rather than failing the
		// start when the embedded one would not stage and the channel is blocked.
		return nil
	}
	b, err := fetchBundle("")
	if err != nil {
		return err
	}
	_, err = h.PutDPIBundle(b.manifest, b.sig, b.archive)
	return err
}

// embeddedBundleWanted reports whether the bundle shipped inside this build should
// replace what the helper has staged: when nothing is staged, or when the embedded
// one is newer (see api.CompareBundleVersions), so a newer channel bundle than the
// embedded one is kept.
func embeddedBundleWanted(staged, embedded string) bool {
	if staged == "" {
		return true
	}
	return embedded != "" && api.CompareBundleVersions(staged, embedded) < 0
}

// UpdateBundle checks the channel for newer sets and installs them, for the
// "check for updates" on the DPI settings screen.
//
// Only a version newer than both what is installed and what this build carries
// is taken: an older one would be replaced again at the next start, and the
// same one would stop the engine for nothing.
//
// Everything is downloaded before the bypass is touched. A channel that is
// blocked or slow then neither stops a running engine nor keeps the user from
// turning it off meanwhile.
func UpdateBundle() (Update, error) {
	if err := strategyCheckRunning(); err != nil {
		return Update{}, err
	}
	have, err := installedSets()
	if err != nil {
		return Update{}, err
	}
	b, err := fetchBundle(have)
	if err != nil || b == nil {
		return Update{Version: have}, err
	}
	if err := strategyCheckRunning(); err != nil { // started meanwhile
		return Update{Version: have}, err
	}
	engineOp.Lock()
	defer engineOp.Unlock()
	defer announce()
	return installBundle(b)
}

// installedSets is the version of the sets a start would run: the newer of
// what the helper has and what this build carries.
func installedSets() (string, error) {
	bypass.Lock()
	h := bypass.h
	bypass.Unlock()
	if h == nil {
		// Off: a throwaway connection, so no lease is left open with no engine.
		tmp, err := dialEngine()
		if err != nil {
			return "", err
		}
		defer tmp.Close()
		h = tmp
	}
	have := ""
	if st, err := h.DPIStatus(); err == nil {
		have = st.BundleVersion
	}
	if e := embeddedManifest().Version; api.CompareBundleVersions(have, e) < 0 {
		have = e
	}
	return have, nil
}

// installBundle hands the helper new sets. It stops a running engine for it —
// the directory the engine runs from is the one being replaced — so the engine
// is started again here: on the new sets, or, when the helper refused them, on
// the old ones, which are still in place. engineOp is held.
func installBundle(b *bundleFiles) (Update, error) {
	bypass.Lock()
	h, wasOn := bypass.h, bypass.run.on
	bypass.Unlock()
	if h == nil || !wasOn {
		tmp, err := dialEngine()
		if err != nil {
			return Update{}, err
		}
		defer tmp.Close()
		h = tmp
	}
	_, err := h.PutDPIBundle(b.manifest, b.sig, b.archive)
	out := Update{Version: b.version, Updated: err == nil}
	if err != nil {
		out.Version, _ = installedSets()
	}
	if !wasOn {
		return out, err
	}
	if rerr := startLocked(); rerr != nil {
		syncAfterFailure()
		why := "the new sets were installed, but the bypass did not start on them: "
		if err != nil {
			why = "the bypass could not be restarted: "
		} else {
			err = rerr
		}
		bypass.Lock()
		if !bypass.run.on {
			bypass.note = why + rerr.Error()
		}
		bypass.Unlock()
	}
	return out, err
}

// bundleFiles is one version of the sets as the channel has it: the signed
// manifest, its signature and the archive it names.
type bundleFiles struct {
	version  string
	manifest []byte
	sig      string
	archive  []byte
}

// fetchBundle downloads the channel's sets; nil when they are not newer than
// have ("" takes any). Nothing is verified here: the archive's address is read
// from the manifest before anything has checked it, which decides only what is
// downloaded — the helper takes neither unless the signature and the checksums
// hold.
func fetchBundle(have string) (*bundleFiles, error) {
	m, manifest, sig, err := fetchManifest()
	if err != nil {
		return nil, err
	}
	if have != "" && api.CompareBundleVersions(m.Version, have) <= 0 {
		return nil, nil
	}
	if err := m.CheckCompat(Version); err != nil {
		// The helper would say the same, after stopping the engine for it.
		return nil, err
	}
	client := ChannelClient(60 * time.Second)
	archive, err := selfupdate.FetchBounded(client, m.ArchiveURL, api.MaxBundleBytes+1)
	if err != nil {
		// The same file from the manifest's mirror, when the archive is on
		// GitHub's raw host, which is the one a censor blocks first. Safe to take
		// from anywhere: the helper checks the archive against the hash in the
		// signed manifest.
		if mirror := githackMirror(m.ArchiveURL); mirror != "" {
			if a, merr := selfupdate.FetchBounded(client, mirror, api.MaxBundleBytes+1); merr == nil {
				archive, err = a, nil
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("download the bundle archive: %w", err)
	}
	if int64(len(archive)) > api.MaxBundleBytes {
		return nil, errors.New("the bundle archive is larger than allowed")
	}
	return &bundleFiles{version: m.Version, manifest: manifest, sig: sig, archive: archive}, nil
}

// readChannelManifest tells the channel's manifest and signature from any other
// answer that comes with a 200: a provider's page about a blocked site, a
// network's sign-in page.
func readChannelManifest(manifest, sig []byte) (m zapret.Manifest, err error) {
	if err := json.Unmarshal(manifest, &m); err != nil {
		return m, fmt.Errorf("bundle manifest will not parse: %w", err)
	}
	if m.Version == "" {
		return m, errors.New("bundle manifest names no version")
	}
	if !strings.HasPrefix(m.ArchiveURL, "https://") {
		return m, errors.New("bundle manifest has no https archive url")
	}
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig))); err != nil || len(raw) != ed25519.SignatureSize {
		return m, errors.New("bundle manifest comes without a signature")
	}
	return m, nil
}

// fetchManifest pulls zapret.json and its signature from the first mirror
// that has them. No verification here — that is the helper's, with the key the
// app does not hold.
func fetchManifest() (m zapret.Manifest, manifest []byte, sig string, err error) {
	client := ChannelClient(15 * time.Second)
	last := errors.New("no bundle mirror configured")
	for _, u := range manifestURLs {
		var s []byte
		if manifest, last = selfupdate.FetchBounded(client, u, 256*1024); last != nil {
			continue
		}
		if s, last = selfupdate.FetchBounded(client, u+".sig", 1024); last != nil {
			continue
		}
		if m, last = readChannelManifest(manifest, s); last != nil {
			continue
		}
		return m, manifest, string(s), nil
	}
	return zapret.Manifest{}, nil, "", fmt.Errorf("fetch the bundle manifest: %w", last)
}

// githackMirror is raw.githack.com's copy of a raw.githubusercontent.com URL,
// or "" for any other URL.
func githackMirror(u string) string {
	const raw = "https://raw.githubusercontent.com/"
	if rest, ok := strings.CutPrefix(u, raw); ok {
		return "https://raw.githack.com/" + rest
	}
	return ""
}
