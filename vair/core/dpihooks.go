package core

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"

	"vair/internal/dpi"
	"vair/internal/link"
)

// What the DPI bypass (internal/dpi) needs from the program.
func init() {
	dpi.Logf = vlog
	dpi.Load = func() dpi.Settings {
		settingsMu.RLock()
		defer settingsMu.RUnlock()
		return appSettings.dpiSettings()
	}
	dpi.Change = changeDPISettings
	dpi.Emit = func(event string, payload any) { state.broadcast(SSEEvent{Type: event, Payload: payload}) }

	dpi.Session = func() dpi.SessionState {
		cs := state.conn.snap()
		return dpi.SessionState{Up: cs.Status == ConnConnected, Coming: cs.Status == ConnConnecting, TUN: cs.Mode == ModeTUN}
	}
	dpi.Carries = func() bool {
		ok, _ := probeLiveTunnel(state.conn)
		return ok
	}
	dpi.Reconnect = reconnectForDPI

	dpi.OpenTab = func() []string { return rawsOf(loadTestEntries(activeTabID(), nil)) }
	dpi.Resolve = preResolveHost
	dpi.Ping = pingOutsideTable
	dpi.PingWidth = currentPingConcurrency
	dpi.TestsRunning = func() bool {
		return atomic.LoadInt32(&state.pingRunning) == 1 || atomic.LoadInt32(&state.speedRunning) == 1 || atomic.LoadInt32(&state.exitRunning) == 1
	}

	dpi.DirectDNS = currentDirectDNS
	dpi.ChannelClient = ownHTTPClient
	dpi.Version = appVersion
	dpi.DataDir = DataDir
	dpi.SingboxBin = func() string {
		_, singbox := engineBins()
		return singbox
	}
}

// dpiSettings are the bypass's settings, copied. nil and empty lists stay
// apart: nil is "never chosen".
func (s *AppSettings) dpiSettings() dpi.Settings {
	return dpi.Settings{
		StartWithApp: s.DPIStartWithApp,
		SitesOff:     s.DPISitesOff,
		Preset:       s.DPIPreset,
		Services:     slices.Clone(s.DPIServices),
		Domains:      slices.Clone(s.DPIDomains),
		Subnets:      slices.Clone(s.DPISubnets),
		GameFilter:   s.DPIGameFilter == nil || *s.DPIGameFilter,
		Fallback:     s.DPIFallback,
		DNS:          strings.TrimSpace(s.DPIDNS),
		VPN:          s.DPIVPN,
		VPNStrategy:  s.DPIVPNStrategy,
		VPNQUIC:      s.DPIVPNQUIC,
		VPNWireGuard: s.DPIVPNWireGuard,
		PickSets:     slices.Clone(s.DPIPickSets),
		PickSites:    slices.Clone(s.DPIPickSites),
	}
}

// changeDPISettings stores what the bypass changes itself: its two halves and
// the strategies. The window sends its whole copy back with the next change it
// makes, so it is told: it would turn these back otherwise.
func changeDPISettings(edit func(*dpi.Settings)) (old, now dpi.Settings) {
	settingsMu.Lock()
	old = appSettings.dpiSettings()
	now = appSettings.dpiSettings()
	edit(&now)
	appSettings.DPISitesOff, appSettings.DPIVPN = now.SitesOff, now.VPN
	appSettings.DPIPreset = now.Preset
	appSettings.DPIVPNStrategy, appSettings.DPIVPNQUIC, appSettings.DPIVPNWireGuard = now.VPNStrategy, now.VPNQUIC, now.VPNWireGuard
	applied := appSettings
	settingsMu.Unlock()
	saveSettings()
	broadcastSettings(applied)
	return old, now
}

// AfterDPISettingsChange applies changed settings of the bypass to a running
// engine.
func AfterDPISettingsChange(old, applied AppSettings) {
	dpi.AfterSettingsChange(old.dpiSettings(), applied.dpiSettings())
}

// reconnectForDPI rebuilds the live session's routes by connecting it again. A
// chain or an AUTO session is left to the connection bar's "reconnect to apply".
func reconnectForDPI(why string) {
	cs := state.conn.snap()
	if cs.Status != ConnConnected {
		return
	}
	if len(cs.Chain) > 0 || autoManaged.Load() {
		vlog("info", "DPI bypass: %s — reconnect to apply it (the connection bar says so)", why)
		return
	}
	reconnectLive(cs, "DPI bypass: "+why)
}

// pingOutsideTable is the ping PING ALL makes, with no row to show it in.
func pingOutsideTable(ctx context.Context, n *link.Node) int64 {
	ms := int64(-1)
	withEngine(n, pingTestBudget(), func(_ int, tr *http.Transport) error { //nolint:errcheck — a failure is a dead server
		if d, err := measurePing(tr, ctx.Done()); err == nil && d >= 0 {
			ms = d
		}
		return nil
	})
	return ms
}

// rawsOf are the entries' links, in their order.
func rawsOf(entries []*ConfigEntry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		e.mu.Lock()
		out[i] = e.Raw
		e.mu.Unlock()
	}
	return out
}

// dpiRows are the session panel's lines for the two halves of the bypass.
func dpiRows() []SessionFactRow {
	sites := SessionFactRow{Label: "DPI bypass for sites", Value: "off"}
	if preset := dpi.SitesBypass(); preset != "" {
		sites.Value = preset
	}
	server := SessionFactRow{Label: "DPI bypass for the VPN server", Value: "off"}
	strategy, note := dpi.ServerBypass()
	if strategy != "" {
		server.Value = strategy
	}
	server.Note = note
	return []SessionFactRow{sites, server}
}
