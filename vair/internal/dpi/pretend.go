package dpi

// Pretend makes the bypass look as if its engine ran for these sites, with
// nothing behind it — or as if it were off, for nil — and returns the way back.
// For the tests of what routes by the bypass.
func Pretend(sites []string) (undo func()) {
	bypass.Lock()
	defer bypass.Unlock()
	run, note := bypass.run, bypass.note
	bypass.run = engineRun{}
	if sites != nil {
		bypass.run = engineRun{on: true, preset: "general", own: sites, routed: sites, sig: listSignature(sites)}
	}
	return func() {
		bypass.Lock()
		defer bypass.Unlock()
		bypass.run, bypass.note = run, note
	}
}

// PretendFallen makes the bypass look as if it ran for sites and the fallback had
// sent fallen through the VPN — or, with no sites, as if its engine had stopped
// by itself with fallen on it.
func PretendFallen(sites, fallen []string) (undo func()) {
	undoRun := Pretend(sites)
	bypass.Lock()
	lost, toVPN := bypass.lost, bypass.lostToVPN
	if sites == nil {
		bypass.lost, bypass.lostToVPN = engineRun{on: true, routed: fallen, sig: listSignature(fallen)}, true
	} else {
		bypass.run.routed = append(append([]string(nil), sites...), fallen...)
		bypass.run.bySet = map[string][]string{ownSet: sites, "fallen": fallen}
	}
	bypass.Unlock()
	fb.Lock()
	via := fb.via
	fb.via = map[string]bool{"fallen": true}
	fb.Unlock()
	return func() {
		fb.Lock()
		fb.via = via
		fb.Unlock()
		bypass.Lock()
		bypass.lost, bypass.lostToVPN = lost, toVPN
		bypass.Unlock()
		undoRun()
	}
}

// PretendVPNCheck makes it look as if the strategies for the VPN servers were
// being checked, until over.
func PretendVPNCheck() (over func()) {
	vpnPicking.Store(true)
	return func() { vpnPicking.Store(false) }
}
