//go:build linux

package main

import (
	"errors"
	"fmt"
	"net/netip"

	"vair/helper/api"
	"vair/helper/dpirun"
	"vair/helper/zapret"
)

// The protocol-6 DPI handlers, Linux side. They mirror dpi_handlers_windows.go —
// one engine per machine, owned by the connection that started it, stopped when
// that connection goes — with the two differences the platform forces:
//
//   - Ownership carries no user identity. The socket's group is the whole access
//     check (see run_linux.go), so there is no same-seat or elevated-admin path
//     as on Windows; either a connection holds the engine or it does not.
//   - The engine is nfqws2 reading an nfqueue, not winws2 on WinDivert. The
//     exclusion that keeps the tunnel out of interception is not a command-line
//     filter here; it is handed to the engine, which puts it in the nft rules
//     that feed the queue (see configureExcludes).

// dpiFakeRange is sing-box's fakeip pool. Its addresses are routed into the
// tunnel, so nfqws2 must never intercept them; it is excluded from the capture
// rules explicitly. Harmless to exclude when no tunnel is up — nothing uses the
// range then.
const dpiFakeRange = "198.18.0.0/15"

// mayDriveDPI says whether s may start, stop or re-bundle the DPI engine: no one
// holds it, or s itself does.
func (srv *server) mayDriveDPI(s *session) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	return srv.dpiOwner == nil || srv.dpiOwner == s
}

// putDPIBundle verifies and installs a new bundle. A running engine is stopped
// first: the active directory has to move, and a directory in use will not. The
// app restarts DPI afterwards.
func (srv *server) putDPIBundle(s *session, req *api.Request) error {
	if !srv.mayDriveDPI(s) {
		return errors.New("another client's session owns the DPI engine")
	}
	if len(req.Manifest) == 0 || req.Sig == "" || len(req.Bundle) == 0 {
		return errors.New("a bundle needs a manifest, a signature and an archive")
	}
	if len(req.Bundle) > api.MaxBundleBytes {
		return fmt.Errorf("the bundle archive is %d bytes, over the %d limit", len(req.Bundle), api.MaxBundleBytes)
	}
	srv.stopDPIEngine()
	if _, err := srv.bundles.Stage(req.Manifest, req.Sig, req.Bundle); err != nil {
		return err
	}
	return nil
}

// startDPI runs nfqws2 from the active bundle on the chosen preset.
func (srv *server) startDPI(s *session, req *api.Request) error {
	if !srv.mayDriveDPI(s) {
		return errors.New("another client's session owns the DPI engine")
	}
	m, dir := srv.bundles.Current()
	if m == nil {
		return errors.New("no DPI bundle is installed")
	}
	// Validate the untrusted selection now, even though attaching the services
	// and the user's own domains to the preset's profiles is a later step: the
	// contract holds from the start, and bad input is refused early.
	if err := zapret.CheckServiceIDs(req.Services, func(id string) bool { _, ok := m.Service(id); return ok }); err != nil {
		return err
	}
	if _, err := zapret.CleanDomains(req.Domains); err != nil {
		return err
	}
	run, args, err := srv.buildDPIArgs(m, dir, req)
	if err != nil {
		return err
	}

	// The addresses the nft rules must let past unqueued — the fakeip pool and
	// the VPN servers — go to the engine before start; it reads them when it puts
	// the table up. The runner is always the Linux engine here; the assertion is
	// a guard against a future refactor, not a case that happens.
	eng, ok := srv.dpi.(*dpiEngineLinux)
	if !ok {
		return errors.New("the DPI engine is not the nfqws2 engine")
	}
	// The VPN servers the VPN profile takes are not kept out: their handshake is
	// what it acts on.
	excluded := run.Excluded(req.ServerIPs)
	var exStr []string
	for _, a := range excluded {
		exStr = append(exStr, a.String())
	}
	v4, v6 := splitExcludes(dpiFakeRange, exStr)
	eng.configureExcludes(v4, v6)
	// The capture lives in the nft rules here, not in the argv: the defaults plus
	// whatever ports the profiles filter on (a voice section's UDP ranges), and
	// the handshakes of the UDP VPN servers.
	tcp, udp := zapret.PlanCapturePorts(run.Plan)
	eng.configureCapture(tcp, udp)
	var hs dpiHandshakes
	for _, a := range run.UDPAddrs() {
		if a.Is4() {
			hs.V4 = append(hs.V4, a.String())
		} else {
			hs.V6 = append(hs.V6, a.String())
		}
	}
	hs.Ports = run.UDPPorts()
	eng.configureHandshakes(hs)

	srv.dpi.Stop() // a restart by the same owner replaces the running one
	// Only now, with every check passed and the old engine down, is the list of
	// the user's own domains replaced: a refused start leaves the running
	// engine's file alone.
	if _, err := srv.bundles.WriteUserDomains(run.Domains); err != nil {
		return err
	}
	if err := srv.bundles.WriteVPN(run, excluded); err != nil {
		srv.bundles.ClearRuntime()
		return err
	}
	// A preset that fools with TCP timestamps needs them on (see dpi_tcpts.go).
	if err := srv.tcpts.Need(zapret.UsesTCPTimestamps(args)); err != nil {
		srv.bundles.ClearRuntime()
		return err
	}
	onGiveUp := func() {
		srv.turns.dpi.Lock()
		defer srv.turns.dpi.Unlock()
		if srv.dpi.Status().Running {
			return // started again meanwhile
		}
		srv.tcpts.Restore()
		srv.mu.Lock()
		srv.dpiOwner = nil
		srv.mu.Unlock()
		// Tell the owner: its switch would otherwise go on showing a bypass that
		// is no longer there.
		s.write(&api.Response{DPI: srv.dpiStatus()})
	}
	logf := func(l api.LogLine) { s.write(&api.Response{Log: &l}) }
	if err := srv.dpi.Start(dir, args, run.Label(), logf, onGiveUp); err != nil {
		srv.tcpts.Restore()
		// A freshly staged bundle that will not run is reverted, so an update
		// cannot leave DPI unusable; the app starts again on the previous one.
		if reverted, rbErr := srv.bundles.Rollback(); rbErr == nil && reverted {
			return fmt.Errorf("the new bundle would not run (%v) — reverted to the previous bundle; start again", err)
		}
		return err
	}
	srv.bundles.MarkConfirmed()
	srv.mu.Lock()
	srv.dpiOwner = s
	srv.mu.Unlock()
	return nil
}

// updateDPIVPNTargets hands the running engine a new set of VPN servers; see
// dpirun.Store.UpdateVPNTargets.
func (srv *server) updateDPIVPNTargets(s *session, req *api.Request) error {
	if !srv.mayDriveDPI(s) {
		return errors.New("another client's session owns the DPI engine")
	}
	if req.VPN == nil {
		return errors.New("no VPN servers given")
	}
	if !srv.dpi.Status().Running {
		return errors.New("the DPI bypass is not running")
	}
	return srv.bundles.UpdateVPNTargets(req.VPN.Targets)
}

// stopDPI ends the engine on request.
func (srv *server) stopDPI(s *session) error {
	if !srv.mayDriveDPI(s) {
		return errors.New("another client's session owns the DPI engine")
	}
	srv.stopDPIEngine()
	return nil
}

// stopDPIEngine stops nfqws2, drops its nft table, clears the user-domain
// runtime file and forgets its owner. Used by the stop request, by an owner's
// disconnect and by shutdown.
func (srv *server) stopDPIEngine() {
	srv.dpi.Stop()
	srv.tcpts.Restore()
	srv.bundles.ClearRuntime()
	srv.mu.Lock()
	srv.dpiOwner = nil
	srv.mu.Unlock()
}

// dpiManifest reports what the staged bundle offers — ids and names only, no
// paths — for the window's preset and service pickers. Empty when no bundle is
// staged. Ungated, like status: it reveals nothing privileged.
func (srv *server) dpiManifest() *api.DPIManifest {
	m, _ := srv.bundles.Current()
	return dpirun.ManifestOf(m)
}

// dpiStatus is what dpi_status and the DPI requests report: whether nfqws2 runs,
// its preset, and the active bundle's version. Unlike Windows there is no
// conflicting-tool check — a second nfqueue consumer is not something to detect
// the way a second WinDivert bypass is.
func (srv *server) dpiStatus() *api.DPIState {
	st := srv.dpi.Status()
	if m, _ := srv.bundles.Current(); m != nil {
		st.BundleVersion = m.Version
	}
	st.TCPTimestamps = st.Running && srv.tcpts.Active()
	if st.Running {
		var ids api.DPIVPN
		ids, st.VPNTargets = srv.bundles.VPNState()
		st.VPN, st.VPNQUIC, st.VPNWireGuard = ids.Strategy, ids.QUIC, ids.WireGuard
	}
	return &st
}

// buildDPIArgs plans the start (dpirun.PlanRun), then assembles nfqws2's
// command line: the standard Lua, the queue number its nft rules feed, the VPN
// profile in front, the preset's strategy, the hostlists that scope the desync
// to the user's selection and, when the game filter is on and the preset has
// one, its game section. The tunnel exclusion is deliberately absent here — on
// Linux it lives in the nft rules, not the argv (see configureExcludes and
// dpiNftScript). It writes nothing: the run comes back for the caller to write
// its lists.
func (srv *server) buildDPIArgs(m *zapret.Manifest, dir string, req *api.Request) (run dpirun.Run, args []string, err error) {
	run, err = dpirun.PlanRun(srv.bundles, m, dir, req)
	if err != nil {
		return run, nil, err
	}
	args, err = zapret.BuildNfqwsArgs(zapret.NfqwsCommand{Plan: run.Plan, QueueNum: dpiQueue})
	return run, args, err
}

// splitExcludes sorts the fakeip range and the server addresses into the v4 and
// v6 sets the nft script builds. Prefixes and bare addresses are both accepted;
// anything that will not parse is dropped rather than passed into a rule.
func splitExcludes(fakeRange string, serverIPs []string) (v4, v6 []string) {
	add := func(s string) {
		if p, err := netip.ParsePrefix(s); err == nil {
			if p.Addr().Is4() {
				v4 = append(v4, s)
			} else {
				v6 = append(v6, s)
			}
			return
		}
		if a, err := netip.ParseAddr(s); err == nil {
			if a.Is4() {
				v4 = append(v4, s)
			} else {
				v6 = append(v6, s)
			}
		}
	}
	add(fakeRange)
	for _, ip := range serverIPs {
		add(ip)
	}
	return v4, v6
}
