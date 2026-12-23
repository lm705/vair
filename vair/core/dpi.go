package core

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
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

// DPI-bypass control, the app's side (3.0.0). The engine (winws2 under the
// helper) belongs to the connection that started it, so the app keeps ONE
// connection open for as long as the bypass is on: close it and the helper
// stops the engine. It is separate from the tunnel's connection and from the
// block-control one, because the bypass has its own life — on with a VPN, on
// without one, off while a tunnel runs.
//
// What a recipe does to a packet is the signed bundle's business and the beta's
// to judge; nothing here runs or inspects the engine's traffic. This is the
// switch, the bundle the engine runs, keeping the connection alive, and knowing
// — rather than assuming — whether the engine is still up.

var dpi struct {
	sync.Mutex
	h *tunclient.Client // the kept connection that owns the engine; nil when none
	// run is what the engine was started with; the zero value while it is not
	// running. Routing reads it: the sites it names leave around the VPN.
	run dpiRun
	// held is the run a check of strategies has taken the engine from, and gives
	// it back to when it is over (borrowDPI); nil when none runs. What the bypass
	// sends around the VPN is read from it meanwhile (routedRunLocked).
	held *dpiRun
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
	// (waitDPIStart). nil at any other time.
	starting chan struct{}
}

// dpiDial opens a connection to whoever runs the engine (dialDPI). A variable
// for the tests.
var dpiDial = dialDPI

// dpiOp serialises whole operations — a start, a stop, a bundle update, a
// restart — each of which is several exchanges with the helper. dpi.Mutex only
// guards the fields.
var dpiOp sync.Mutex

// dpiRun is one run of the engine, as the app asked for it.
type dpiRun struct {
	on       bool
	preset   string
	services []string
	own      []string // the user's own sites, as host names
	routed   []string // own plus the services' lists: what goes around the VPN
	// bySet is routed by where each site came from: a set's id, or dpiOwnSet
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

// DPIInfo is what the window shows of the bypass: whether it runs, with what,
// and — when it does not although it was on — why.
type DPIInfo struct {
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
	// SitesOn is the sites' half as chosen (DPISitesOff turned around): the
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

// DPIUpdate is the outcome of a check for newer sets.
type DPIUpdate struct {
	Version string `json:"version"` // what is installed after the check
	Updated bool   `json:"updated"` // false when it already was the newest
}

// dpiClient returns the kept DPI connection, dialling one if there is none or
// the last has gone. The connection is deliberately long-lived: it is the lease
// the helper reads to know the bypass still has an owner.
func dpiClient() (*tunclient.Client, error) {
	dpi.Lock()
	defer dpi.Unlock()
	if dpi.h != nil {
		select {
		case <-dpi.h.Done():
			dpi.h = nil
		default:
			return dpi.h, nil
		}
	}
	h, err := dpiDial()
	if err != nil {
		return nil, err
	}
	dpi.h = h
	go watchDPIConn(h)
	return h, nil
}

// errDPIConnLost is why the bypass is not running once the kept connection has
// ended without having been closed here: the helper stops the engine with it.
var errDPIConnLost = errors.New("the connection to the Vair service was lost, and the bypass stopped with it")

// watchDPIConn waits for the kept connection to end. When it ends without
// having been closed here, its owner is gone and the engine with it, and the
// window must stop showing the bypass as on.
func watchDPIConn(h *tunclient.Client) {
	<-h.Done()
	dpiEngineLost(h, errDPIConnLost.Error())
}

// dpiComingUp says that the bypass is coming up from off. The function it
// returns says that this is over, whichever way it went.
func dpiComingUp() (over func()) {
	ch := make(chan struct{})
	dpi.Lock()
	dpi.starting = ch
	dpi.Unlock()
	return sync.OnceFunc(func() {
		dpi.Lock()
		if dpi.starting == ch {
			dpi.starting = nil
		}
		dpi.Unlock()
		close(ch)
	})
}

// dpiStartWait is how long a connection or a test waits for a bypass that is
// coming up. The engine alone takes some four seconds to be called started.
const dpiStartWait = 15 * time.Second

// waitDPIStart waits while the bypass is coming up. A connection made before
// that is over goes out without it: its server's handshake unchanged, the
// bypass's sites written into the routes of the VPN — so with the bypass and the
// last connection both set to come up with the program, every launch ended in a
// connection asking to be made again.
func waitDPIStart(ctx context.Context) {
	dpi.Lock()
	ch := dpi.starting
	dpi.Unlock()
	if ch == nil {
		return
	}
	t := time.NewTimer(dpiStartWait)
	defer t.Stop()
	select {
	case <-ch:
	case <-ctx.Done():
	case <-t.C:
	}
}

// dpiLaunchOver ends the coming up that expectDPIAtLaunch announced; nil when
// there was none.
var dpiLaunchOver func()

// expectDPIAtLaunch announces the start of maybeStartDPIAtLaunch, which comes
// once the engines are unpacked: the last session is brought back before that,
// and has to know that the bypass is on its way.
func expectDPIAtLaunch() {
	if dpiStartWithApp() {
		dpiLaunchOver = dpiComingUp()
	}
}

// closeDPIClient drops the connection, which tells the helper to stop the
// engine. Used when the bypass is turned off and at shutdown.
func closeDPIClient() {
	dpi.Lock()
	h := dpi.h
	dpi.h = nil
	dpi.Unlock()
	if h != nil {
		h.Close()
	}
}

// strategyCheckRunning is why the bypass is not to be touched now: a check of
// strategies has the engine, for minutes, and puts it back when it is over. nil
// when none runs.
func strategyCheckRunning() error {
	if dpiPicking.Load() {
		return errors.New("the strategies for sites are being checked — wait for the check to finish, or cancel it")
	}
	return testsAllowed()
}

// strategyCheckGate lets one check begin at a time.
var strategyCheckGate sync.Mutex

// beginStrategyCheck makes flag's check (dpiPicking, dpiVPNPicking) the one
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

// borrowDPI takes the engine for a check of strategies. dpiOp is held until
// giveBack, which puts the bypass back as it was: on the chosen strategies, or
// off.
func borrowDPI() (giveBack func()) {
	dpiOp.Lock()
	dpi.Lock()
	was := dpi.run
	dpi.held = &was
	dpi.Unlock()
	return func() {
		var err error
		if was.on {
			err = startDPILocked()
		}
		if !was.on || err != nil {
			// Refused, the engine is still on the strategy tried last.
			stopDPILocked()
		}
		dpi.Lock()
		dpi.held = nil
		if err != nil {
			dpi.note = "the bypass could not be restarted: " + err.Error()
		}
		dpi.Unlock()
		dpiOp.Unlock()
		if err != nil {
			vlog("warning", "DPI bypass: it did not come back on after the check of strategies: %v", err)
		}
	}
}

// routedRunLocked is the run that says which sites leave around the VPN. During
// a check of strategies it is the one the check gives the engine back to: a
// connection made then would otherwise get routes for the sites being checked,
// and a live one was told to reconnect at every strategy. dpi is held.
func routedRunLocked() dpiRun {
	if dpi.held != nil {
		return *dpi.held
	}
	return dpi.run
}

// SetDPIEnabled turns the bypass on or off. Whether it is on is the engine's to
// say, never a stored switch: that would outlive the program, and the engine
// does not.
func SetDPIEnabled(on bool) error {
	if err := strategyCheckRunning(); err != nil {
		return err
	}
	dpiOp.Lock()
	defer dpiOp.Unlock()
	defer broadcastDPI()
	if !on {
		stopDPILocked()
		return nil
	}
	defer dpiComingUp()()
	ensureADPIHalf()
	if err := startDPILocked(); err != nil {
		syncDPIAfterFailure()
		return err
	}
	return nil
}

// ensureADPIHalf turns the sites' half on when neither half is: the bypass is
// being turned on as a whole (the dpi control, a launch), and it was last
// turned off half by half — so nothing says which to bring back, and the
// sites are what it was before it had halves.
func ensureADPIHalf() {
	vpnOn, _ := dpiVPNSelection()
	if vpnOn || dpiSitesSelected() {
		return
	}
	settingsMu.Lock()
	appSettings.DPISitesOff = false
	applied := appSettings
	settingsMu.Unlock()
	saveSettings()
	broadcastSettings(applied)
}

// SetDPIPart turns one half of the bypass on or off — "sites" or "vpn" — the
// way the DPI panel shows them: each on while the engine runs with it. The
// engine runs while either is on. Turning one on while the engine is off starts
// it with that half alone (the other one shows off, so it stays off); turning
// off the last one stops it, and the halves keep what was on, which is what the
// dpi control in the main window brings back.
func SetDPIPart(part string, on bool) error {
	if part != "sites" && part != "vpn" {
		return fmt.Errorf("no such part of the bypass: %q", part)
	}
	if err := strategyCheckRunning(); err != nil {
		return err
	}
	dpiOp.Lock()
	defer dpiOp.Unlock()
	defer broadcastDPI()
	dpi.Lock()
	running := dpi.run.on
	dpi.Unlock()

	settingsMu.Lock()
	oldSites, oldVPN := !appSettings.DPISitesOff, appSettings.DPIVPN
	sites, vpn := oldSites, oldVPN
	if !running {
		sites, vpn = false, false
	}
	if part == "sites" {
		sites = on
	} else {
		vpn = on
	}
	settingsMu.Unlock()

	if !sites && !vpn {
		// The last half off: the bypass stops, the halves stay as they were.
		stopDPILocked()
		return nil
	}
	if !running {
		defer dpiComingUp()()
	}
	write := func(sites, vpn bool) {
		settingsMu.Lock()
		appSettings.DPISitesOff, appSettings.DPIVPN = !sites, vpn
		applied := appSettings
		settingsMu.Unlock()
		saveSettings()
		// The window sends its whole copy back with the next change it makes:
		// it must hold these, or it would turn them back.
		broadcastSettings(applied)
	}
	write(sites, vpn)
	if err := startDPILocked(); err != nil {
		syncDPIAfterFailure()
		// Put the halves back: a refused restart leaves the engine running on
		// what it had, and the switches must show that — not the change that
		// did not happen; with nothing running, the dpi control must not bring
		// back the half that could not start.
		write(oldSites, oldVPN)
		return err
	}
	return nil
}

// dpiPlan is the selection a start runs with.
type dpiPlan struct {
	preset   string
	services []string
	own      []string
	subnets  []string // the chosen IP sets the sets still define
	game     bool
}

// planDPI turns the stored choice into what the engine can be started with on
// the sets m describes: a preset the sets still have, the services they still
// define (the defaults when the user never chose), the user's sites as bare
// host names, and the game filter only where the preset has a game section.
func planDPI(m api.DPIManifest) dpiPlan {
	p, over := planDPISelection(m)
	pickSites.Lock()
	bare := pickSites.bare
	pickSites.Unlock()
	if bare || (!over && !dpiSitesSelected()) {
		// The sites' half is off: the engine has the VPN servers only.
		p.services, p.own, p.subnets, p.game = []string{}, nil, nil, false
	}
	return p
}

// planDPISelection is planDPI before the sites' switch: the sites as chosen,
// which the panel shows whether that half is on or not — or, during a pass of
// the preset picker (over), the sites it checks.
func planDPISelection(m api.DPIManifest) (dpiPlan, bool) {
	preset, services, domains, game := dpiSelection()
	p := dpiPlan{
		preset:   reconcileDPIPreset(preset, m),
		services: reconcileDPIServices(services, m),
		own:      dpiHosts(domains),
	}
	pickSites.Lock()
	over := pickSites.on
	if over {
		// A pass of the preset picker: the sites it checks, whatever the bypass
		// works on (dpi_pick.go).
		p.services = reconcileDPIServices(append([]string{}, pickSites.services...), m)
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
		p.services = defaultDPIServiceIDs(m)
	}
	for _, id := range dpiSubnetSelection() {
		for _, it := range m.Subnets {
			if it.ID == id {
				p.subnets = append(p.subnets, id)
			}
		}
	}
	for _, it := range m.Presets {
		if it.ID == p.preset {
			p.game = game && it.Game
		}
	}
	return p, over
}

// dpiHosts reads the user's own sites the way the routing lists are read — a
// pasted address, a port, "*.", a name in another script all come down to the
// host — and keeps the ones that are host names. An entry of another kind (an
// address, an expression) is left out: the engine's list takes names only, and
// one stray entry used to make the helper refuse the whole start.
func dpiHosts(domains []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range domains {
		if strings.TrimSpace(d) == "" {
			continue
		}
		m, err := enginecfg.ParseRule(d)
		if err != nil || m.Key != "domain_suffix" || seen[m.Value] || !strings.Contains(m.Value, ".") {
			if err != nil || m.Key != "domain_suffix" {
				vlog("warning", "DPI bypass: %q is not a site name and is left out", d)
			}
			continue
		}
		seen[m.Value] = true
		out = append(out, m.Value)
	}
	return out
}

// startDPILocked stages the sets if the helper's are missing or older, then
// starts the engine on the planned selection. dpiOp is held.
func startDPILocked() error { return startDPIWith("") }

// startDPIWith is startDPILocked on a given preset instead of the chosen one —
// the user's sites and options otherwise. The preset picker tries each in turn
// this way. "" means the chosen one. dpiOp is held.
func startDPIWith(presetOverride string) error {
	h, err := dpiClient()
	if err != nil {
		return err
	}
	if err := ensureBundleStaged(h); err != nil {
		return err
	}
	// Planned against what the helper has staged NOW — after the staging above —
	// because that is what it will run; the window's own view (DPIManifest) may
	// be a step ahead of it.
	m, err := h.DPIManifest()
	if err != nil {
		return err
	}
	plan := planDPI(m)
	if presetOverride != "" {
		plan.preset = reconcileDPIPreset(presetOverride, m)
		if plan.preset != presetOverride {
			return fmt.Errorf("the installed DPI sets have no preset %q", presetOverride)
		}
		_, _, _, game := dpiSelection()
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
	servers := dpiExcludedServers()
	vpn, vpnWant, vpnGen := planVPNRequest(m)
	if vpn == nil && len(plan.services) == 0 && len(plan.own) == 0 && len(plan.subnets) == 0 {
		if on, _ := dpiVPNSelection(); on {
			if !dpiSitesSelected() {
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
		bySet[dpiOwnSet] = append([]string(nil), plan.own...)
	}
	if len(plan.services) > 0 {
		lists, lerr := h.DPILists(plan.services)
		if lerr != nil {
			vlog("warning", "DPI bypass: the lists of the chosen sets could not be read (%v) — their sites stay in the VPN", lerr)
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
	dpi.Lock()
	if dpi.h != h {
		// It ended after the engine had started: the engine is down again.
		dpi.Unlock()
		return errDPIConnLost
	}
	dpi.run = dpiRun{on: true, preset: plan.preset, services: plan.services, own: plan.own,
		routed: routed, bySet: bySet, sig: listSignature(routed), servers: servers, game: plan.game, since: time.Now(),
		vpnWant: vpnWant}
	var sent []api.DPIVPNTarget
	if vpn != nil {
		dpi.run.vpn = vpnKinds{TLS: vpn.Strategy, QUIC: vpn.QUIC, WireGuard: vpn.WireGuard}
		dpi.run.vpnTargets, sent = len(vpn.Targets), vpn.Targets
	}
	setVPNSent(sent)
	dpi.note, dpi.warn = "", warn
	dpi.Unlock()
	if vpn != nil {
		markVPNApplied(vpnGen)
	}
	return nil
}

// syncDPIAfterFailure brings the app's view back in line after a start that
// failed. A first start leaves nothing running; a restart may have left the
// previous engine up (the helper refused the request) or down (the new one would
// not start) — the helper is asked which.
func syncDPIAfterFailure() {
	dpi.Lock()
	h := dpi.h
	dpi.Unlock()
	running := false
	if h != nil {
		if st, err := h.DPIStatus(); err == nil {
			running = st.Running
		}
	}
	if running {
		return // the previous run is still up, with what it was started with
	}
	dpi.Lock()
	dpi.run = dpiRun{}
	dpi.Unlock()
	closeDPIClient()
}

// reconcileDPIPreset keeps the stored preset if the bundle still offers it, else
// falls back to the first preset the bundle has (empty only when it has none) —
// so a preset saved against an older bundle does not block the start.
func reconcileDPIPreset(preset string, m api.DPIManifest) string {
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

// reconcileDPIServices drops service ids the bundle no longer offers. A stored
// selection that is now entirely stale becomes nil, so the caller substitutes the
// bundle default instead of starting with an empty hostlist; a genuine empty
// choice (one the user cleared) stays empty, which the helper refuses.
func reconcileDPIServices(services []string, m api.DPIManifest) []string {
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

// defaultDPIServiceIDs are the services the sets mark default — what a fresh
// install turns on before the user has chosen anything, so the bypass is not
// empty out of the box.
func defaultDPIServiceIDs(m api.DPIManifest) []string {
	var ids []string
	for _, s := range m.Services {
		if s.Default {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// stopDPILocked stops the engine. The connection is dropped so the helper does
// not keep the bypass owned by a connection with nothing to drive. dpiOp is held.
func stopDPILocked() {
	dpi.Lock()
	h := dpi.h
	dpi.run = dpiRun{}
	dpi.note, dpi.warn = "", ""
	dpi.Unlock()
	if h != nil {
		h.DPIStop() //nolint:errcheck — closing the connection stops it regardless
	}
	closeDPIClient()
}

// dpiEngineLost records that the engine h owns is gone without having been
// asked to stop — the helper said so, or the connection ended — and tells the
// window. The switch used to go on showing "on", and the sites it names went on
// being routed around the VPN for a bypass that was no longer there. Nothing
// happens when h is not the kept connection any more: what is lost then is an
// engine the app has already replaced or stopped.
func dpiEngineLost(h *tunclient.Client, why string) {
	dpi.Lock()
	if h == nil || dpi.h != h {
		dpi.Unlock()
		return
	}
	select {
	case <-h.Done():
		dpi.h = nil
	default:
	}
	was := dpi.run
	dpi.run = dpiRun{}
	if was.on {
		dpi.note = why
	}
	dpi.Unlock()
	if !was.on {
		return
	}
	vlog("error", "DPI bypass stopped: %s", why)
	fallbackEngineLost(was)
	broadcastDPI()
}

// dpiRecheckQueued coalesces the questions of dpiRecheck.
var dpiRecheckQueued atomic.Bool

// dpiRecheck asks the helper whether the engine the app believes is up really
// is, after a sign that it is not: a status that said so, or the helper's word
// that it has given up on it. Neither is an answer by itself. Both may be about
// an engine that was being replaced at that moment — a restart, new sets — and
// arrive once the new one runs; taken at their word they showed the bypass as
// off while it worked, and sent its sites back into the VPN. So the question is
// asked again between operations, when nothing is being replaced.
func dpiRecheck() {
	if !dpiRecheckQueued.CompareAndSwap(false, true) {
		return
	}
	dpiOp.Lock()
	defer dpiOp.Unlock()
	dpiRecheckQueued.Store(false)
	dpi.Lock()
	h, on := dpi.h, dpi.run.on
	dpi.Unlock()
	if h == nil || !on {
		return
	}
	st, err := h.DPIStatus()
	if err != nil || st.Running {
		return // a connection that ended is watchDPIConn's
	}
	why := "the DPI engine stopped on its own and was not restarted — the log has its last lines"
	if st.Conflict != "" {
		why = "another DPI-bypass tool is running (" + st.Conflict + ") — close it and turn the bypass on again"
	}
	dpiEngineLost(h, why)
}

// broadcastDPI tells every window what the bypass is doing now.
func broadcastDPI() {
	state.broadcast(SSEEvent{Type: "dpi_update", Payload: DPIStatus()})
}

// DPIStatus is what the window reads: whether the engine runs and with what,
// the installed sets' version, a conflicting tool, and why it stopped if it did.
// It uses the kept connection when there is one, and a throwaway query otherwise
// so the answer does not depend on the bypass being on.
func DPIStatus() DPIInfo {
	dpi.Lock()
	h, run, note, warn := dpi.h, dpi.run, dpi.note, dpi.warn
	dpi.Unlock()

	var st api.DPIState
	asked := false
	if h != nil {
		if s, err := h.DPIStatus(); err == nil {
			st, asked = s, true
		}
	}
	if !asked {
		if tmp, err := dpiDial(); err == nil {
			if s, err := tmp.DPIStatus(); err == nil {
				st = s
			}
			tmp.Close()
		}
	}
	info := DPIInfo{BundleVersion: st.BundleVersion, Conflict: st.Conflict, Note: note, Warn: warn}
	if run.on && asked && !st.Running {
		// The helper does not run what the app believes is up. Asked again when no
		// operation is under way; the window hears of it if it is so.
		go dpiRecheck()
	}
	m := DPIManifest()
	info.VPNOn, info.VPN = dpiVPNSelection()
	info.SitesOn = dpiSitesSelected()
	info.VPN = reconcileVPNStrategy(info.VPN, m)
	info.VPNNone = info.VPN == ""
	quic, wg := dpiVPNUDPSelection()
	if quic != "" {
		info.VPNQUIC = vpnStrategyOfKind(quic, m, api.VPNProtoQUIC)
	}
	if wg != "" {
		info.VPNWireGuard = vpnStrategyOfKind(wg, m, api.VPNProtoWireGuard)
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
		plan := planDPI(m)
		info.Preset, info.Services, info.Game = plan.preset, plan.services, plan.game
		info.OwnDomains = len(plan.own)
	}
	if !run.on || len(run.services)+len(run.own) == 0 {
		// The sites' half is not running: the panel still shows what it would
		// work on, so turning it on is not a surprise.
		sel, _ := planDPISelection(m)
		info.Services, info.OwnDomains, info.Game = sel.services, len(sel.own), sel.game
	}
	if info.Services == nil {
		info.Services = []string{}
	}
	info.Fallback = dpiFallbackOn()
	if info.Fallback {
		info.FallbackVia, info.FallbackChecked, info.FallbackNote = dpiFallbackState()
	}
	return info
}

// dpiRoutedDomains are the sites that leave around the VPN while the bypass
// runs — the user's own and those of the chosen sets — and nil while it does
// not, whatever the settings say: a site sent direct for a bypass that is not
// there is simply a site sent direct.
//
// A set the fallback to the VPN has taken out (dpi_fallback.go) is not among
// them: its sites go where the routing mode sends them until the bypass opens
// them again.
func dpiRoutedDomains() []string {
	run := dpiRunNow()
	if !run.on {
		return nil
	}
	return withoutFallenSets(append([]string(nil), run.routed...), run.bySet, dpiFallbackVia())
}

// dpiRoutedSig is a short signature of what the bypass routes around the VPN —
// empty while it is off — for a session to remember what it was built with: the
// routes are written when a connection starts, so turning the bypass on or off,
// or changing its sites, reaches a live connection only when it reconnects. The
// sets the fallback has sent through the VPN are part of it.
func dpiRoutedSig() string {
	run := dpiRunNow()
	if !run.on || run.sig == "" {
		return ""
	}
	if via := dpiFallbackViaList(); len(via) > 0 {
		return run.sig + "/" + strings.Join(via, ",")
	}
	return run.sig
}

// dpiRunNow is a copy of what the bypass runs with, or comes back to after a
// check of strategies (the slices are shared, and never written after a start).
func dpiRunNow() dpiRun {
	dpi.Lock()
	defer dpi.Unlock()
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

// DPIManifest is what the UI reads for its preset and service pickers. It shows
// the newer of what the helper has staged and what ships embedded in this build:
// a fresh install has staged nothing (embedded wins), and a build newer than the
// bundle a previous install left staged must offer its new presets at once, not
// only after DPI is turned on — which is what re-stages it. The staged bundle
// wins when it is the same or newer (one fetched from the signed channel). Empty
// only when there is neither.
func DPIManifest() api.DPIManifest {
	helperM := dpiManifestFromHelper()
	embedded := embeddedDPIManifest()
	if embeddedBundleWanted(helperM.Version, embedded.Version) {
		return embedded
	}
	if helperM.Version != "" || len(helperM.Presets) > 0 {
		return helperM
	}
	return embedded
}

// dpiManifestFromHelper asks the helper what it has staged, over the kept
// connection when the bypass is on and a throwaway query otherwise. Zero when
// the helper has no bundle or is unreachable.
func dpiManifestFromHelper() api.DPIManifest {
	dpi.Lock()
	h := dpi.h
	dpi.Unlock()
	if h != nil {
		if m, err := h.DPIManifest(); err == nil {
			return m
		}
	}
	tmp, err := dpiDial()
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

// embeddedDPIManifest reads the presets and sets the embedded bundle offers,
// for the UI, without going through the helper. These are our own compiled-in
// bytes, so they are parsed for display without re-verifying — the helper still
// verifies the signature before it stages or runs anything from them.
func embeddedDPIManifest() api.DPIManifest {
	if len(embeddedDPIBundle.manifest) == 0 {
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
	if err := json.Unmarshal(embeddedDPIBundle.manifest, &m); err != nil {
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

// embeddedDPIBundle is the bundle compiled into this build, set once at startup
// by the Windows embedding seam. It is staged with the helper when the helper
// has none, so the DPI engine works offline on a fresh install; the signed
// channel is the fallback and the source of updates. Written at init, before
// any goroutine reads it, so it needs no lock.
var embeddedDPIBundle struct {
	manifest, sig, archive []byte
}

// SetEmbeddedDPIBundle records the bundle that ships inside Vair. A build with
// no embedded bundle never calls it and the fields stay nil.
func SetEmbeddedDPIBundle(manifest, sig, archive []byte) {
	embeddedDPIBundle.manifest = manifest
	embeddedDPIBundle.sig = sig
	embeddedDPIBundle.archive = archive
}

// maybeStartDPIAtLaunch brings the bypass up at startup when the user asked for
// it to run from launch. Errors are logged, not surfaced: a launch is not where
// a modal belongs, and the main window's dpi control shows the real state.
func maybeStartDPIAtLaunch() {
	if dpiLaunchOver == nil {
		return
	}
	defer dpiLaunchOver()
	ensureADPIHalf()
	dpiOp.Lock()
	err := startDPILocked()
	if err != nil {
		syncDPIAfterFailure()
	}
	dpiOp.Unlock()
	if err != nil {
		vlog("warning", "DPI bypass did not start at launch: %v", err)
		dpi.Lock()
		dpi.note = "the bypass did not start with Vair: " + err.Error()
		dpi.Unlock()
	}
	// The window read the state while this was still starting: tell it again.
	broadcastDPI()
}

// ── restarts ─────────────────────────────────────────────────────────────────

// dpiRestartQueued coalesces restarts: a second request while one is waiting
// adds nothing, since the waiting one reads the settings when it runs.
var dpiRestartQueued atomic.Bool

// queueDPIRestart restarts a running engine on the current settings and server
// list, in the background. Nothing happens when the bypass is off.
func queueDPIRestart(why string) {
	dpi.Lock()
	on := dpi.run.on
	dpi.Unlock()
	if !on || !dpiRestartQueued.CompareAndSwap(false, true) {
		return
	}
	go func() {
		dpiOp.Lock()
		defer dpiOp.Unlock()
		dpiRestartQueued.Store(false)
		dpi.Lock()
		on := dpi.run.on
		dpi.Unlock()
		if !on {
			return // turned off while this waited
		}
		vlog("info", "DPI bypass: restarting the engine (%s)", why)
		if err := startDPILocked(); err != nil {
			vlog("warning", "DPI bypass: the restart was refused: %v", err)
			syncDPIAfterFailure()
			dpi.Lock()
			if dpi.run.on {
				dpi.warn = "the change was not applied: " + err.Error()
			} else {
				dpi.note = "the bypass could not be restarted: " + err.Error()
			}
			dpi.Unlock()
		}
		broadcastDPI()
	}()
}

// AfterDPISettingsChange applies a changed preset, selection or game filter to
// a running engine: it is restarted on the new choice. These settings used to
// wait for the next time the bypass was turned on, which made "try another
// preset" a three-step affair.
func AfterDPISettingsChange(old, applied AppSettings) {
	if old.DPIFallback != applied.DPIFallback {
		dpiFallbackSwitched(applied.DPIFallback)
	}
	same := old.DPIPreset == applied.DPIPreset && (old.DPIGameFilter == nil || *old.DPIGameFilter) == (applied.DPIGameFilter == nil || *applied.DPIGameFilter) &&
		old.DPIVPN == applied.DPIVPN && old.DPIVPNStrategy == applied.DPIVPNStrategy &&
		old.DPIVPNQUIC == applied.DPIVPNQUIC && old.DPIVPNWireGuard == applied.DPIVPNWireGuard &&
		old.DPISitesOff == applied.DPISitesOff &&
		sameStrings(old.DPIDomains, applied.DPIDomains) && sameStrings(old.DPIServices, applied.DPIServices) &&
		sameStrings(old.DPISubnets, applied.DPISubnets) &&
		(old.DPIServices == nil) == (applied.DPIServices == nil)
	if same {
		return
	}
	dpi.Lock()
	on := dpi.run.on
	dpi.Unlock()
	if on {
		queueDPIRestart("the bypass settings changed")
	} else {
		broadcastDPI() // the would-be selection the window shows has changed
	}
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ── the VPN servers ──────────────────────────────────────────────────────────

// dpiServersKept bounds the list of servers kept out of interception — what one
// dpi_start may carry.
const dpiServersKept = api.MaxServerIPs

// noteVPNServers records the addresses a VPN connection dials, so the engine
// keeps them out of interception. winws2 captures by port before any profile is
// consulted, so a server on 443 would otherwise have every packet of the tunnel
// pass through the bypass engine — slower, for traffic it has no business with.
// The exclusion is part of the engine's start, so a server it has not seen yet
// means a restart; one seen recently does not.
func noteVPNServers(ips ...string) {
	var fresh []string
	dpi.Lock()
	for _, ip := range ips {
		p := net.ParseIP(strings.TrimSpace(ip))
		if p == nil || p.IsLoopback() || p.IsUnspecified() {
			continue
		}
		s := p.String()
		// Move to the end: the list is ordered by recency.
		kept := dpi.servers[:0:0]
		for _, have := range dpi.servers {
			if have != s {
				kept = append(kept, have)
			}
		}
		dpi.servers = append(kept, s)
		if !containsString(dpi.run.servers, s) && !(dpi.run.vpn.any() && vpnTargetSent(s)) {
			fresh = append(fresh, s)
		}
	}
	if n := len(dpi.servers); n > dpiServersKept {
		dpi.servers = append([]string(nil), dpi.servers[n-dpiServersKept:]...)
	}
	on := dpi.run.on
	dpi.Unlock()
	if on && len(fresh) > 0 {
		queueDPIRestart("a VPN server to keep out of interception")
	}
}

func containsString(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// dpiExcludedServers are the VPN servers a start keeps out of interception.
func dpiExcludedServers() []string {
	dpi.Lock()
	defer dpi.Unlock()
	return append([]string(nil), dpi.servers...)
}

// ── the signed bundle channel ────────────────────────────────────────────────

// dpiManifestURLs are where zapret.json is published, mirrored like the update
// manifest. The signature travels beside it (".sig"); the helper verifies both
// the manifest and the archive, so the app only has to deliver the bytes.
var dpiManifestURLs = []string{
	"https://raw.githubusercontent.com/lm705/vair/main/zapret.json",
	"https://raw.githack.com/lm705/vair/main/zapret.json",
}

// dpiChannelClient makes the client the channel is asked with: through the VPN
// while one is up (ownHTTPClient). A variable for the tests.
var dpiChannelClient = ownHTTPClient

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
	embedded := embeddedDPIManifest().Version
	// Stage the embedded bundle when the helper has none, OR when the one it has
	// is older than the one shipped inside this build. Skipping on any bundle at
	// all let a bundle from an earlier install keep hiding this build's presets,
	// services and — the bug that surfaced — their default flags, so DPI started
	// with nothing selected.
	if !embeddedBundleWanted(staged, embedded) {
		return nil
	}
	if len(embeddedDPIBundle.manifest) > 0 {
		if _, err := h.PutDPIBundle(embeddedDPIBundle.manifest, string(embeddedDPIBundle.sig), embeddedDPIBundle.archive); err == nil {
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
	b, err := fetchDPIBundle("")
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

// UpdateDPIBundle checks the channel for newer sets and installs them, for the
// "check for updates" on the DPI settings screen.
//
// Only a version newer than both what is installed and what this build carries
// is taken: an older one would be replaced again at the next start, and the
// same one would stop the engine for nothing.
//
// Everything is downloaded before the bypass is touched. A channel that is
// blocked or slow then neither stops a running engine nor keeps the user from
// turning it off meanwhile.
func UpdateDPIBundle() (DPIUpdate, error) {
	if err := strategyCheckRunning(); err != nil {
		return DPIUpdate{}, err
	}
	have, err := installedDPISets()
	if err != nil {
		return DPIUpdate{}, err
	}
	b, err := fetchDPIBundle(have)
	if err != nil || b == nil {
		return DPIUpdate{Version: have}, err
	}
	if err := strategyCheckRunning(); err != nil { // started meanwhile
		return DPIUpdate{Version: have}, err
	}
	dpiOp.Lock()
	defer dpiOp.Unlock()
	defer broadcastDPI()
	return installDPIBundle(b)
}

// installedDPISets is the version of the sets a start would run: the newer of
// what the helper has and what this build carries.
func installedDPISets() (string, error) {
	dpi.Lock()
	h := dpi.h
	dpi.Unlock()
	if h == nil {
		// Off: a throwaway connection, so no lease is left open with no engine.
		tmp, err := dpiDial()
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
	if e := embeddedDPIManifest().Version; api.CompareBundleVersions(have, e) < 0 {
		have = e
	}
	return have, nil
}

// installDPIBundle hands the helper new sets. It stops a running engine for it —
// the directory the engine runs from is the one being replaced — so the engine
// is started again here: on the new sets, or, when the helper refused them, on
// the old ones, which are still in place. dpiOp is held.
func installDPIBundle(b *dpiBundle) (DPIUpdate, error) {
	dpi.Lock()
	h, wasOn := dpi.h, dpi.run.on
	dpi.Unlock()
	if h == nil || !wasOn {
		tmp, err := dpiDial()
		if err != nil {
			return DPIUpdate{}, err
		}
		defer tmp.Close()
		h = tmp
	}
	_, err := h.PutDPIBundle(b.manifest, b.sig, b.archive)
	out := DPIUpdate{Version: b.version, Updated: err == nil}
	if err != nil {
		out.Version, _ = installedDPISets()
	}
	if !wasOn {
		return out, err
	}
	if rerr := startDPILocked(); rerr != nil {
		syncDPIAfterFailure()
		why := "the new sets were installed, but the bypass did not start on them: "
		if err != nil {
			why = "the bypass could not be restarted: "
		} else {
			err = rerr
		}
		dpi.Lock()
		if !dpi.run.on {
			dpi.note = why + rerr.Error()
		}
		dpi.Unlock()
	}
	return out, err
}

// dpiBundle is one version of the sets as the channel has it: the signed
// manifest, its signature and the archive it names.
type dpiBundle struct {
	version  string
	manifest []byte
	sig      string
	archive  []byte
}

// fetchDPIBundle downloads the channel's sets; nil when they are not newer than
// have ("" takes any). Nothing is verified here: the archive's address is read
// from the manifest before anything has checked it, which decides only what is
// downloaded — the helper takes neither unless the signature and the checksums
// hold.
func fetchDPIBundle(have string) (*dpiBundle, error) {
	m, manifest, sig, err := fetchDPIManifest()
	if err != nil {
		return nil, err
	}
	if have != "" && api.CompareBundleVersions(m.Version, have) <= 0 {
		return nil, nil
	}
	if err := m.CheckCompat(appVersion); err != nil {
		// The helper would say the same, after stopping the engine for it.
		return nil, err
	}
	client := dpiChannelClient(60 * time.Second)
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
	return &dpiBundle{version: m.Version, manifest: manifest, sig: sig, archive: archive}, nil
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

// fetchDPIManifest pulls zapret.json and its signature from the first mirror
// that has them. No verification here — that is the helper's, with the key the
// app does not hold.
func fetchDPIManifest() (m zapret.Manifest, manifest []byte, sig string, err error) {
	client := dpiChannelClient(15 * time.Second)
	last := errors.New("no bundle mirror configured")
	for _, u := range dpiManifestURLs {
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
