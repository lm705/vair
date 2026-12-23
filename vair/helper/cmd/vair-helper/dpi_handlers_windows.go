package main

import (
	"errors"
	"fmt"

	"vair/helper/api"
	"vair/helper/dpirun"
)

// The protocol-6 DPI handlers. They sit beside the tunnel handlers in
// server_windows.go and follow the same rules: one engine per machine, owned by
// the connection that started it, drivable by that seat or an elevated
// administrator and no one else. What a start, a stop and a new bundle do is
// dpirun.Win's — the same sequence the portable app runs for itself; this file
// adds who may ask.

// dpiWin is the DPI bypass over this service's store, engine and timestamp
// guard.
func (srv *server) dpiWin() *dpirun.Win {
	return &dpirun.Win{Store: srv.bundles, Engine: srv.dpi, TS: srv.tcpts, BinDir: srv.p.binDir(), Turn: &srv.turns.dpi}
}

// mayDriveDPI says whether s may start, stop or re-bundle the DPI engine.
func (srv *server) mayDriveDPI(s *session) (bool, string) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.dpiOwner == nil || sameSeat(srv.dpiOwner, s) || s.who.admin {
		return true, ""
	}
	return false, srv.dpiOwner.who.user
}

// putDPIBundle verifies and installs a new bundle, stopping a running engine
// first. The app restarts DPI afterwards.
func (srv *server) putDPIBundle(s *session, req *api.Request) error {
	if ok, holder := srv.mayDriveDPI(s); !ok {
		return fmt.Errorf("the DPI engine belongs to %s's session", holder)
	}
	err := srv.dpiWin().PutBundle(req.Manifest, req.Sig, req.Bundle)
	srv.mu.Lock()
	srv.dpiOwner = nil // the engine is down either way
	srv.mu.Unlock()
	return err
}

// startDPI runs winws2 from the active bundle on the chosen preset.
func (srv *server) startDPI(s *session, req *api.Request) error {
	if srv.unsafeDir != "" {
		return errors.New(srv.unsafeDir)
	}
	if ok, holder := srv.mayDriveDPI(s); !ok {
		return fmt.Errorf("the DPI engine belongs to %s's session", holder)
	}
	onGiveUp := func() {
		srv.mu.Lock()
		srv.dpiOwner = nil
		srv.mu.Unlock()
		// Tell the owner: its switch would otherwise go on showing a bypass that
		// is no longer there.
		s.write(&api.Response{DPI: srv.dpiStatus()})
	}
	if err := srv.dpiWin().Start(req, s.logf, onGiveUp); err != nil {
		return err
	}
	srv.mu.Lock()
	srv.dpiOwner = s
	srv.mu.Unlock()
	return nil
}

// updateDPIVPNTargets hands the running engine a new set of VPN servers.
func (srv *server) updateDPIVPNTargets(s *session, req *api.Request) error {
	if ok, holder := srv.mayDriveDPI(s); !ok {
		return fmt.Errorf("the DPI engine belongs to %s's session", holder)
	}
	return srv.dpiWin().UpdateVPNTargets(req.VPN)
}

// stopDPI ends the engine on request.
func (srv *server) stopDPI(s *session) error {
	if ok, holder := srv.mayDriveDPI(s); !ok {
		return fmt.Errorf("the DPI engine belongs to %s's session", holder)
	}
	srv.stopDPIEngine()
	return nil
}

// stopDPIEngine stops winws2, puts the timestamps back, clears the user-domain
// runtime file and forgets its owner. Used by the stop request, by an owner's
// disconnect and by shutdown.
func (srv *server) stopDPIEngine() {
	srv.dpiWin().StopEngine()
	srv.mu.Lock()
	srv.dpiOwner = nil
	srv.mu.Unlock()
}

// dpiManifest reports what the staged bundle offers. Ungated, like status: it
// reveals nothing privileged.
func (srv *server) dpiManifest() *api.DPIManifest { return srv.dpiWin().Manifest() }

// dpiStatus is what dpi_status and the DPI requests report.
func (srv *server) dpiStatus() *api.DPIState { return srv.dpiWin().Status() }
