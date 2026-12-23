package core

import (
	"strings"
)

// Settings: the DPI bypass.

// effectiveDPIDomains are the sites the DPI bypass works on while it is running
// — the user's own and those of the chosen sets — else nil. They go direct
// (around the VPN) so the engine can act on them, and resolve through Direct DNS
// rather than FakeIP for the same reason. What decides is the engine actually
// being up (see dpiRoutedDomains), not the stored switch: that one outlives the
// program, and the engine does not.
func effectiveDPIDomains() []string { return dpiRoutedDomains() }

// dpiStartWithApp reports whether the bypass should come up at launch.
func dpiStartWithApp() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.DPIStartWithApp
}

// dpiSelection is what a dpi_start needs from the settings: the preset and the
// sites to bypass. The slices are copied so a caller cannot race a settings
// write through them.
func dpiSelection() (preset string, services, domains []string, game bool) {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	// Preserve the nil/empty distinction a plain append would flatten: nil stays
	// nil (never chosen → the caller substitutes the bundle defaults), an empty
	// list stays a non-nil empty slice (chosen to be empty → left as is).
	if appSettings.DPIServices != nil {
		services = append([]string{}, appSettings.DPIServices...)
	}
	domains = append([]string(nil), appSettings.DPIDomains...)
	return appSettings.DPIPreset, services, domains, appSettings.DPIGameFilter == nil || *appSettings.DPIGameFilter
}

// currentDPIDNS is the stored choice for the bypass sites' names: "" (the
// default, Quad9), a preset's name (quad9, cloudflare, google, adguard),
// "direct", or the user's own address or URL — read by BypassDoH.
func currentDPIDNS() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return strings.TrimSpace(appSettings.DPIDNS)
}

// dpiSubnetSelection is the chosen IP sets, copied.
func dpiSubnetSelection() []string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return append([]string(nil), appSettings.DPISubnets...)
}

// dpiSitesSelected is the sites' half of the bypass as chosen: on unless it
// was turned off.
func dpiSitesSelected() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return !appSettings.DPISitesOff
}

// dpiPickSelection is what the preset picker checks, as stored: nil for "as
// the bypass".
func dpiPickSelection() (sets, sites []string) {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	if appSettings.DPIPickSets != nil {
		sets = append([]string{}, appSettings.DPIPickSets...)
	}
	if appSettings.DPIPickSites != nil {
		sites = append([]string{}, appSettings.DPIPickSites...)
	}
	return sets, sites
}

// dpiVPNSelection is the VPN servers' bypass as chosen: on, and the strategy
// for the TLS servers.
func dpiVPNSelection() (on bool, strategy string) {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.DPIVPN, appSettings.DPIVPNStrategy
}

// dpiVPNUDPSelection is the strategies chosen for the UDP servers, "" for a
// kind left off.
func dpiVPNUDPSelection() (quic, wireguard string) {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.DPIVPNQUIC, appSettings.DPIVPNWireGuard
}
