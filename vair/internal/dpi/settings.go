package dpi

import "slices"

// Settings are the bypass's, as core's AppSettings holds them (its DPI fields
// say what each one is). A copy: nothing in it is shared.
type Settings struct {
	StartWithApp bool
	SitesOff     bool // the half for sites
	Preset       string
	Services     []string // nil: never chosen, so the sets' own defaults
	Domains      []string // the user's own sites
	Subnets      []string
	GameFilter   bool
	Fallback     bool
	DNS          string // read by enginecfg.BypassDoH

	VPN                                bool // the half for the VPN servers
	VPNStrategy, VPNQUIC, VPNWireGuard string
	PickSets, PickSites                []string // what a check of strategies opens; nil: as the bypass
}

// sameEngine reports whether the engine runs the same way with both.
func (s Settings) sameEngine(o Settings) bool {
	return s.Preset == o.Preset && s.GameFilter == o.GameFilter && s.SitesOff == o.SitesOff &&
		s.VPN == o.VPN && s.VPNStrategy == o.VPNStrategy && s.VPNQUIC == o.VPNQUIC && s.VPNWireGuard == o.VPNWireGuard &&
		slices.Equal(s.Domains, o.Domains) && slices.Equal(s.Subnets, o.Subnets) &&
		slices.Equal(s.Services, o.Services) && (s.Services == nil) == (o.Services == nil)
}
