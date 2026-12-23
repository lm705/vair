package services

import (
	"vair/helper/api"
	"vair/internal/dpi"
)

// DPIService is the window's handle on the DPI-bypass engine (3.0.0): the `dpi`
// control in the header reads Status and flips SetEnabled, and the settings
// screen refreshes the bundle. Starting and stopping the engine, keeping the
// connection to the helper, and the signed bundle channel all live in internal/dpi; this
// is only the binding the frontend calls.
type DPIService struct{}

// Status reports whether the bypass is running and with what — the preset, the
// sets, the user's own sites — the installed sets' version, a conflicting tool,
// and why it stopped if it stopped by itself. While it is off, the selection is
// what a start would use. Safe to call at any time — it opens a throwaway query
// when the bypass is off. The same value arrives as the dpi_update event
// whenever it changes.
func (DPIService) Status() dpi.Info { return dpi.Status() }

// SetEnabled turns the bypass on or off. On failure it returns the reason (no
// bundle installed, no preset chosen, the helper unreachable, a conflicting
// tool) for the window to show, and leaves the switch as it was.
func (DPIService) SetEnabled(on bool) error { return dpi.SetEnabled(on) }

// SetPart turns one half of the bypass on or off: "sites" or "vpn". The engine
// runs while either is on; see dpi.SetPart.
func (DPIService) SetPart(part string, on bool) error { return dpi.SetPart(part, on) }

// UpdateBundle checks the signed channel for newer presets and lists and
// installs them — the helper verifies the signature itself — restarting a
// running bypass on them. It reports the installed version and whether it
// changed. For the "check for updates" on the DPI settings screen.
func (DPIService) UpdateBundle() (dpi.Update, error) { return dpi.UpdateBundle() }

// Manifest is what the staged bundle offers — the presets and sets the settings
// screen lets the user pick. Empty when nothing is installed.
func (DPIService) Manifest() api.DPIManifest { return dpi.Manifest() }

// StartPick checks every preset against the chosen sites in the background:
// first with the bypass off, then once per preset. Progress and the result come
// as dpi_pick events; it returns at once, or with the reason it cannot run.
//
// group is the strategies to check: "*" all of them, "" the built-in ones, or a
// group of the package ("flowseal", "zapretgui").
func (DPIService) StartPick(group string) error { return dpi.StartPick(group) }

// CancelPick stops a running check; the bypass is put back as it was.
func (DPIService) CancelPick() { dpi.CancelPick() }

// PickStatus is the check's progress, or the last result.
func (DPIService) PickStatus() dpi.PickState { return dpi.PickStatus() }

// UsePreset makes a preset the chosen one and turns the bypass on with it.
func (DPIService) UsePreset(id string) error { return dpi.UsePreset(id) }

// StartVPNPick checks every strategy for one kind of VPN server against the
// servers of that kind in the open tab, in the background: their ping with the
// bypass off, then once per strategy. Progress and the result come as
// dpi_vpn_pick events; it returns at once, or with the reason it cannot run.
//
// kind: "tls", "quic" (Hysteria, Hysteria2, TUIC) or "wireguard".
// group: as for StartPick ("igareck" for Igareck's).
func (DPIService) StartVPNPick(kind, group string) error { return dpi.StartVPNPick(kind, group) }

// CancelVPNPick stops a running check; the bypass is put back as it was.
func (DPIService) CancelVPNPick() { dpi.CancelVPNPick() }

// VPNPickStatus is the check's progress, or the last result.
func (DPIService) VPNPickStatus() dpi.VPNPickState { return dpi.VPNPickStatus() }

// UseVPNStrategy makes a strategy the chosen one for its kind of VPN server and
// turns that bypass on with it.
func (DPIService) UseVPNStrategy(id string) error { return dpi.UseVPNStrategy(id) }
