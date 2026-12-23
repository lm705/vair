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

// PretendVPNCheck makes it look as if the strategies for the VPN servers were
// being checked, until over.
func PretendVPNCheck() (over func()) {
	vpnPicking.Store(true)
	return func() { vpnPicking.Store(false) }
}
