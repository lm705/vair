package core

// Shell-facing odds and ends ported from the 1.10 handlers: app capability
// info (TUN gating), and re-pinging the connected config across tabs.

import (
	"runtime"
)

// AppInfo mirrors the 1.10 app_info payload — the frontend gates the TUN mode
// pill on singbox availability + admin rights.
type AppInfo struct {
	SingboxAvailable bool   `json:"singbox_available"`
	IsAdmin          bool   `json:"is_admin"`
	OS               string `json:"os"`
	// Caps is what the UI should gate on. IsAdmin is kept because the existing
	// conn-bar reads it, but it now means "TUN can start right now" rather than
	// "the process is elevated" — on Linux the GUI is unprivileged by design, so
	// the literal question stops being the useful one.
	Caps Capabilities `json:"caps"`
}

// GetAppInfo reports engine availability and elevation for the UI.
func GetAppInfo() AppInfo {
	state.mu.RLock()
	sb := state.singboxBin != ""
	state.mu.RUnlock()
	caps := currentCaps()
	caps.TesterReport = testerBuild
	return AppInfo{SingboxAvailable: sb, IsAdmin: caps.TUNReady, OS: runtime.GOOS, Caps: caps}
}
