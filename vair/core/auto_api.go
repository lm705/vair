package core

import (
	"context"
	"slices"
	"vair/internal/dpi"
	"vair/internal/link"
)

// AutoEnabled reports whether the auto-connect master toggle is on.
func AutoEnabled() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.AutoConnect
}

// SetAuto flips the auto-connect master toggle. Enabling has the servers tested
// and the fastest working one connected; disabling stops the supervision and
// leaves the connection as it is.
func SetAuto(enabled bool) {
	settingsMu.Lock()
	was := appSettings.AutoConnect
	appSettings.AutoConnect = enabled
	settingsMu.Unlock()
	switch {
	case enabled && !was:
		autoAdminNoted.Store(false) // say it again if the rights are still missing
		autoTestFirst.Store(true)
		autoWant.Store(true)
		if cs := state.conn.snap(); cs.Status == ConnConnected {
			broadcastAuto("health", cs.EntryName, cs.ConnRaw, "")
		} else {
			broadcastAuto("idle", "", "", "")
		}
	case !enabled && was:
		// The connection stays. Switching AUTO off used to disconnect whatever was
		// up — a server connected by hand included — which neither the switch's
		// description nor the wiki said.
		autoTestFirst.Store(false)
		autoWant.Store(false)
		stopTests(ofKind(testAuto))
		// The switch lives in the AUTO window, and without this the main window's
		// AUTO button went on showing the mode as on.
		broadcastAuto("off", "", "", "")
	}
	autoKick()
	saveSettings()
}

// AutoSwitch is the panel's "Switch now": another server in the supervisor's
// next round. It returns why it cannot, or "".
func AutoSwitch() string {
	if !AutoEnabled() {
		return switchAutoOff
	}
	now := ""
	if cs := state.conn.snap(); cs.Status == ConnConnected {
		now = cs.ConnRaw
	}
	if len(autoCandidates(autoPool(), now, nil)) == 0 {
		return switchNoCandidates
	}
	autoWant.Store(true)
	autoForce.Store(true)
	autoKick()
	return ""
}

// AutoSwitchUnseen is AutoSwitch for the tray's menu, beside which there is no place
// for the reason.
func AutoSwitchUnseen() {
	if AutoSwitch() == switchNoCandidates {
		desktopNotify("Vair", notifyNotSwitched(false))
	}
}

// Why "Switch now" did nothing, for the panel.
const (
	switchAutoOff      = "auto-connect is off"
	switchNoCandidates = "there is nothing to switch to: the candidate tabs have no other configurations"
)

// AutoCandDTO is one row of the AUTO panel's ranked candidate list.
type AutoCandDTO struct {
	Name    string  `json:"name"`
	Raw     string  `json:"raw"`
	Tab     string  `json:"tab"`
	Delay   int64   `json:"delay"`
	Status  Status  `json:"status"`
	Speed   float64 `json:"speed_mbps"`
	Current bool    `json:"current"`
	// Stable marks a row whose place in the order came from its measurement
	// history rather than from a single test. Without it, a ranking mode that
	// puts a 100 ms server above an 80 ms one — because the 80 answers two
	// times in three — reads as a bug.
	Stable bool `json:"stable"`
	// CooldownSec is how long AUTO will keep skipping this config after a
	// failure, or 0. The list showed cooled-down configs in their ranked place
	// with nothing to say they were being skipped, so the top of it could be a
	// config the supervisor would not touch for another twenty minutes.
	CooldownSec int `json:"cooldown_sec"`
}

// AutoCandidates returns the ranked candidate pool the supervisor would choose
// from (same ordering as autoCandidates) — ported from handleAutoCandidates.
func AutoCandidates() []AutoCandDTO {
	cs := state.conn.snap()
	connBody := ""
	if cs.Status == ConnConnected {
		// Match the connected config by node BODY, not the full raw: a source
		// refresh re-runs disambiguateNames, which rewrites the raw's #name
		// fragment (e.g. "USA - 2" → "USA - 3"), so raw equality silently loses
		// the highlight after every refresh. The body (uuid@host:port?...) is
		// what actually identifies the connection.
		connBody = link.NodeBody(cs.ConnRaw)
	}
	out := []AutoCandDTO{}
	for _, c := range autoCandidates(autoPool(), "", nil) {
		es := c.entry.snap()
		// Speed is the figure the ranking used: one older than six hours is not
		// counted, and showing it ranked a 12 MB/s row below a 3 MB/s one.
		out = append(out, AutoCandDTO{
			Name:        autoLabel(c.entry),
			Raw:         es.Raw,
			Tab:         c.tabID,
			Delay:       es.Delay,
			Status:      es.PingStatus,
			Speed:       c.speed,
			Current:     connBody != "" && link.NodeBody(es.Raw) == connBody,
			Stable:      c.stable,
			CooldownSec: int(pauseLeft(es.Raw).Seconds()),
		})
	}
	return out
}

// AutoConnectCand connects to a specific candidate chosen in the AUTO panel
// (by raw URL, across tabs). Returns as Connect does.
func AutoConnectCand(raw, mode string) string {
	// By the server: a refresh can have given it another name since the panel
	// read the list.
	cands := autoCandidates(autoPool(), "", nil)
	i := slices.IndexFunc(cands, func(c autoCand) bool { return link.NodeBody(c.raw) == link.NodeBody(raw) })
	if i < 0 {
		return "the configuration is no longer among the candidates"
	}
	found := cands[i]
	// An empty mode means "whatever AUTO would use" — which is the only answer
	// that makes sense from AUTO's own panel, and the one the panel now asks
	// for. It used to pass the proxy/tun pill from the main window instead, so
	// a panel whose Connection mode said TUN brought servers up in proxy: two
	// controls on screen, one of them ignored, and the one being ignored was
	// the one in the same window as the click.
	if mode != string(ModeProxy) && mode != string(ModeTUN) {
		mode = string(autoEffectiveMode())
	}
	p, why := planConnection([]*ConfigEntry{found.entry}, found.tabID, ConnMode(mode))
	if why != "" {
		return refused(found.entry, found.tabID, why)
	}
	p.connectByUser()
	return ""
}

// ReloadPool re-fetches the sources of every tab in the auto-connect candidate
// pool (the AUTO panel's reload button) — the same semantics as the header
// RELOAD, applied to each pool tab.
func ReloadPool() {
	for _, id := range autoPool() {
		Reload(id)
	}
}

// StartBackground launches the auto-connect supervisor, the log flusher, the
// per-tab source auto-refresh loop, and the startup fetch of the SOURCES tab
// (1.10 main.go did `go fetchAndInit()` on every launch — without it the
// Sources list stays empty until a manual RELOAD). The shell calls it once
// the engines are extracted.
func StartBackground() {
	// Auto-connect implies connect-on-startup (1.10 main.go): if the feature is
	// on, arm intent NOW so the supervisor actually connects once entries load
	// and the startup ping ranks them. Without this the startup test ran (via
	// test-after-refresh) but the supervisor stayed idle — autoWant is otherwise
	// only set by the SetAuto toggle / "Switch now".
	settingsMu.RLock()
	autoOn := appSettings.AutoConnect
	toFile := appSettings.LogToFile
	settingsMu.RUnlock()
	if autoOn {
		autoWant.Store(true)
	}
	SetFileLogging(toFile) // re-open the log file if the user left it on
	announceDBRecovery()   // a damaged database found at start: say so
	announceStateRecovery()
	go func() {
		// Its first sweep ranks the servers, and picks among those that answer:
		// not before the bypass that some of them answer only through.
		dpi.WaitStart(context.Background())
		startAutoSupervisor()
	}()
	go logFlushLoop()     // flush batched engine/app logs to the "log" event
	go startAutoRefresh() // per-tab RefreshMin source refresh (1.10 routes.go)
	go dpi.StartAtLaunch()
	go dpi.FallbackLoop() // the fallback to the VPN, when its switch is on
	refreshSourcesAtStart()
}

// refreshSourcesAtStart: only an EMPTY SOURCES list is fetched at launch —
// directly, since there is nothing to connect with otherwise, and with the
// spinner. A list that has configurations keeps them, and the first session
// refreshes it, silently, through the tunnel (afterSessionUp): the fetch at
// every start went out before any tunnel, from the real address.
func refreshSourcesAtStart() {
	if memTabCount("main") > 0 {
		sourcesDeferred.Store(true)
		loadedSignal("main")
		return
	}
	go fetchAndInitSilent(false)
}
