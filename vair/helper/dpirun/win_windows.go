//go:build windows

package dpirun

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"vair/helper/api"
	"vair/helper/wfp"
	"vair/helper/winsys"
	"vair/helper/zapret"
)

// FakeRange is sing-box's fakeip pool. Its addresses are routed into the
// tunnel, and WinDivert's own LAN exclusion does not cover it, so it is
// excluded from interception explicitly. Harmless to exclude when no tunnel is
// up — nothing uses the range then.
const FakeRange = "198.18.0.0/15"

// Win is the DPI bypass on Windows as a whole — the bundle store, the engine,
// the timestamp guard — and the sequence a start, a stop and a new bundle go
// through. The helper service runs it for its clients (adding who may drive
// it); the portable app runs it for itself when it has administrator rights.
// One sequence for both, so the two cannot drift apart.
type Win struct {
	Store  *Store
	Engine Runner
	TS     *TCPTimestamps
	// BinDir is this installation's engine directory: winws2 running from
	// there is this bypass, any other is another tool's
	// (winsys.FindConflictingBypass).
	BinDir string
	// Turn is what the caller holds around every start, stop, new bundle and
	// new set of servers. An engine that gives up waits for it before it clears
	// up, so that it never clears up after the run that replaced it.
	Turn sync.Locker
}

// setBypass tells the kill-switch's blocks what the engine captures
// (wfp.SetBypass). Behind a variable for the tests.
var setBypass = wfp.SetBypass

// captureOf is what a winws2 command line captures, as the blocks take it: the
// ports of its --wf-tcp-out and --wf-udp-out, those its --wf-raw-part
// captures by content name (zapret.RawPartPorts), and those its profiles filter
// on — the UDP VPN servers' handshakes are captured by their shape and address
// whatever their port, and only a profile's ports are where the engine can
// send what it takes.
func captureOf(args []string) wfp.Bypass {
	var b wfp.Bypass
	for _, a := range args {
		name, value, _ := strings.Cut(a, "=")
		var dst *[]wfp.PortRange
		switch name {
		case "--wf-tcp-out", "--filter-tcp":
			dst = &b.TCP
		case "--wf-udp-out", "--filter-udp":
			dst = &b.UDP
		case "--wf-raw-part":
			// A capture by content — the voice profiles' Discord IP discovery
			// on udp/50000-50099 — re-sends what it catches as System too, and
			// a block that does not know its ports stops the voice at the
			// first packet once it leaves the tunnel for the bypass.
			tcp, udp := zapret.RawPartPorts(value)
			for _, r := range tcp {
				b.TCP = append(b.TCP, wfp.PortRange{Lo: uint16(r.Lo), Hi: uint16(r.Hi)})
			}
			for _, r := range udp {
				b.UDP = append(b.UDP, wfp.PortRange{Lo: uint16(r.Lo), Hi: uint16(r.Hi)})
			}
			continue
		default:
			continue
		}
		for _, r := range zapret.ParsePorts(value) {
			*dst = append(*dst, wfp.PortRange{Lo: uint16(r.Lo), Hi: uint16(r.Hi)})
		}
	}
	return b
}

// letBypassOut and closeBypass open the blocks for the engine's packets and
// close them again. Never fatal: without a block they change nothing, and with
// one the log says what the bypass cannot reach.
func letBypassOut(args []string, logf func(api.LogLine)) {
	if err := setBypass(captureOf(args)); err != nil && logf != nil {
		logf(api.LogLine{Src: "helper", Lvl: "warn", Text: "the kill-switch could not be told about the DPI bypass, whose connections it may stop: " + err.Error()})
	}
}

func closeBypass() { setBypass(wfp.Bypass{}) } //nolint:errcheck // a block that stays open for it lets only System out on the bypass ports

// PutBundle verifies and installs a new bundle. A running engine is stopped
// first: the active directory has to move, and a directory in use will not.
func (w *Win) PutBundle(manifest []byte, sig string, archive []byte) error {
	if len(manifest) == 0 || sig == "" || len(archive) == 0 {
		return errors.New("a bundle needs a manifest, a signature and an archive")
	}
	if len(archive) > api.MaxBundleBytes {
		return fmt.Errorf("the bundle archive is %d bytes, over the %d limit", len(archive), api.MaxBundleBytes)
	}
	w.StopEngine()
	_, err := w.Store.Stage(manifest, sig, archive)
	return err
}

// Start runs winws2 from the active bundle on the request's preset and
// selection and, when it names one, the strategy for the VPN servers,
// replacing a running engine. onGiveUp is called if supervision later exhausts
// its restarts, after the timestamps are put back.
func (w *Win) Start(req *api.Request, logf func(api.LogLine), onGiveUp func()) error {
	m, dir := w.Store.Current()
	if m == nil {
		return errors.New("no DPI bundle is installed")
	}
	// The untrusted selection, checked before anything changes.
	if err := zapret.CheckServiceIDs(req.Services, func(id string) bool { _, ok := m.Service(id); return ok }); err != nil {
		return err
	}
	if _, err := zapret.CleanDomains(req.Domains); err != nil {
		return err
	}
	if name, err := winsys.FindConflictingBypass(w.BinDir); err == nil && name != "" {
		return fmt.Errorf("another DPI-bypass tool is running (%s) — close it first", name)
	}
	run, args, excluded, err := w.BuildArgs(m, dir, req)
	if err != nil {
		return err
	}

	w.Engine.Stop() // a restart replaces the running one
	// Only now, with every check passed and the old engine down, are the lists
	// of the user's own domains and of the VPN servers replaced: a refused start
	// leaves the running engine's files alone.
	if _, err := w.Store.WriteUserDomains(run.Domains); err != nil {
		return err
	}
	if err := w.Store.WriteVPN(run, excluded); err != nil {
		w.Store.ClearRuntime()
		return err
	}
	// A preset that fools with TCP timestamps needs them on, or its fakes reach
	// the servers and break the connections; one that does not gets them back
	// as they were.
	if err := w.TS.Need(zapret.UsesTCPTimestamps(args)); err != nil {
		w.Store.ClearRuntime()
		return err
	}
	giveUp := func() {
		w.Turn.Lock()
		defer w.Turn.Unlock()
		if w.Engine.Status().Running {
			return // started again meanwhile
		}
		closeBypass()
		w.TS.Restore()
		if onGiveUp != nil {
			onGiveUp()
		}
	}
	// Before the engine: what it hands back from its very first packet on has
	// to pass a kill-switch block (see wfp.SetBypass).
	letBypassOut(args, logf)
	if err := w.Engine.Start(dir, args, run.Label(), logf, giveUp); err != nil {
		closeBypass()
		w.TS.Restore()
		// A freshly staged bundle that will not run is reverted, so an update
		// cannot leave DPI unusable; the app starts again on the previous one.
		if reverted, rbErr := w.Store.Rollback(); rbErr == nil && reverted {
			return fmt.Errorf("the new bundle would not run (%v) — reverted to the previous bundle; start again", err)
		}
		return err
	}
	w.Store.MarkConfirmed()
	return nil
}

// StopEngine stops winws2, puts the timestamps back and clears the user-domain
// runtime file.
func (w *Win) StopEngine() {
	w.Engine.Stop()
	closeBypass()
	w.TS.Restore()
	w.Store.ClearRuntime()
}

// Status is what the engine is doing, with the staged bundle's version, the
// timestamp guard's state, and another bypass tool when one is why nothing
// runs.
func (w *Win) Status() *api.DPIState {
	st := w.Engine.Status()
	if m, _ := w.Store.Current(); m != nil {
		st.BundleVersion = m.Version
	}
	st.TCPTimestamps = st.Running && w.TS.Active()
	if st.Running {
		var ids api.DPIVPN
		ids, st.VPNTargets = w.Store.VPNState()
		st.VPN, st.VPNQUIC, st.VPNWireGuard = ids.Strategy, ids.QUIC, ids.WireGuard
	} else {
		if name, err := winsys.FindConflictingBypass(w.BinDir); err == nil && name != "" {
			st.Conflict = name
		}
	}
	return &st
}

// Manifest is what the staged bundle offers — ids and names only, no paths —
// for the window's pickers. Empty when no bundle is staged.
func (w *Win) Manifest() *api.DPIManifest {
	m, _ := w.Store.Current()
	return ManifestOf(m)
}

// BuildArgs plans the start (PlanRun), then assembles winws2's command line
// with the capture ports, the exclusion that keeps the tunnel out, the VPN
// profile in front and the hostlists that scope the site profiles to the
// user's selection. It writes nothing: the run comes back for the caller to
// write its lists once the start is certain to go ahead. excluded are the VPN
// servers kept out of the capture — those the VPN profile does not take.
func (w *Win) BuildArgs(m *zapret.Manifest, dir string, req *api.Request) (run Run, args []string, excluded []netip.Addr, err error) {
	run, err = PlanRun(w.Store, m, dir, req)
	if err != nil {
		return run, nil, nil, err
	}
	excluded = run.Excluded(req.ServerIPs)
	fake, _ := netip.ParsePrefix(FakeRange)
	// The tunnel's own addresses, always: WinDivert takes packets at the IP
	// layer of every interface, the TUN adapter's included, and its LAN
	// exclusion tests only where a packet goes, so a program's connection on its
	// way into the tunnel (from 172.19.0.1 to a public address) was captured
	// too, and its fakes landed in the engine's stack as data (api.TUNAddrs).
	// The same connection leaves the machine again from the real adapter, and is
	// acted on there. Found in the test VM: full TUN with the VPN servers'
	// bypass, "the tunnel started but no traffic goes through it".
	//
	// The UDP VPN servers' handshakes are captured by their shape, and nothing
	// else of theirs is (zapret.CaptureFilter).
	exclude, handshakes, err := zapret.CaptureFilter(fake, api.TUNAddrs(), run.UDPAddrs(), excluded)
	if err != nil {
		return run, nil, nil, err
	}
	args, err = zapret.BuildWinwsArgs(zapret.Command{Plan: run.Plan, Exclude: exclude, Handshakes: handshakes})
	return run, args, excluded, err
}

// UpdateVPNTargets hands the running engine a new set of VPN servers; see
// Store.UpdateVPNTargets. ErrVPNRestart when they need a new start.
func (w *Win) UpdateVPNTargets(v *api.DPIVPN) error {
	if v == nil {
		return errors.New("no VPN servers given")
	}
	if !w.Engine.Status().Running {
		return errors.New("the DPI bypass is not running")
	}
	return w.Store.UpdateVPNTargets(v.Targets)
}
