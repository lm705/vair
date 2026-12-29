package core

import (
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"vair/internal/osutil"
)

// AppVersion is the running build version (Settings → Updates row).
func AppVersion() string { return appVersion }

// DataDir is the app data directory (Settings → Data → Open folder).
func DataDir() string { return osutil.DataDir() }

// ProxyOpenToLAN reports whether the proxy ports listen beyond this machine —
// "Allow LAN access" or a custom address — and so need an inbound firewall
// rule for other devices to reach them.
func ProxyOpenToLAN() bool {
	ip := net.ParseIP(proxyBindHost())
	return ip != nil && !ip.IsLoopback()
}

// ProxyPorts returns the user-facing HTTP and SOCKS proxy ports (for the shell's
// firewall rule covering the LAN-shared proxy).
func ProxyPorts() (int, int) { return currentProxyPorts() }

// ResetTotalStats zeroes the persisted lifetime traffic counters (the
// Settings → Statistics "reset total" button) and pushes fresh stats.
func ResetTotalStats() {
	settingsMu.Lock()
	appSettings.StatsTotalUp = 0
	appSettings.StatsTotalDown = 0
	settingsMu.Unlock()
	saveSettings()
	state.broadcast(SSEEvent{Type: "stats_update", Payload: statsSnapshot(nil)})
}

// GetSettings returns a snapshot of the current app settings.
func GetSettings() AppSettings {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings
}

// keepProgramOwned leaves the fields the program keeps itself as they are, for
// a change that comes from a window: a star, the last connection, "a session was
// active", the mode picked on the main window, the remote-access key, the
// service-check list, the permanent exit, AUTO. Each has a setter of its own.
func keepProgramOwned(s *AppSettings, cur AppSettings) {
	s.StatsTotalUp, s.StatsTotalDown = cur.StatsTotalUp, cur.StatsTotalDown
	s.AutoConnect, s.AutoSwitch, s.AutoConnectOnStart = cur.AutoConnect, cur.AutoSwitch, cur.AutoConnectOnStart
	s.Favorites = cur.Favorites
	s.LastConnectedRaw, s.LastConnectedMode, s.LastSessionActive = cur.LastConnectedRaw, cur.LastConnectedMode, cur.LastSessionActive
	s.LastConnectedChain, s.PermanentExit = cur.LastConnectedChain, cur.PermanentExit
	s.SelectedMode = cur.SelectedMode
	s.RemoteToken = cur.RemoteToken
	s.UnlockServices = cur.UnlockServices
	s.UpdateDismissedVersion = cur.UpdateDismissedVersion
	s.ConnTracking = cur.ConnTracking
	s.SettingsRev = cur.SettingsRev
}

// SetSelectedMode records the proxy/tun pill on the main window.
func SetSelectedMode(mode string) {
	if mode != "proxy" && mode != "tun" {
		return
	}
	settingsMu.Lock()
	changed := appSettings.SelectedMode != mode
	appSettings.SelectedMode = mode
	settingsMu.Unlock()
	if changed {
		saveSettings()
	}
}

// ChangeSettings sets the settings a window changed, named as in the settings
// file, and leaves every other one alone. It returns them as they were and as
// they are, for what a change does outside the file (see afterSettingsChange).
//
// A window used to send all of them back as it had them, and with two windows
// open — the AUTO panel, the web interface on a phone — a change made in one put
// back what had just been changed in the other.
func ChangeSettings(patch map[string]any) (was, now AppSettings, err error) {
	data, err := json.Marshal(patch)
	if err != nil {
		return GetSettings(), GetSettings(), err
	}
	var given AppSettings
	if err := json.Unmarshal(data, &given); err != nil {
		return GetSettings(), GetSettings(), err
	}
	was, now = changeSettings(func(s *AppSettings) {
		from, to := reflect.ValueOf(&given).Elem(), reflect.ValueOf(s).Elem()
		for i := range to.NumField() {
			name, _, _ := strings.Cut(to.Type().Field(i).Tag.Get("json"), ",")
			if _, ok := patch[name]; ok {
				to.Field(i).Set(from.Field(i))
			}
		}
	})
	return was, now, nil
}

// changeSettings makes a change to the settings, puts right what cannot be used
// as given, saves them and tells every window.
func changeSettings(change func(s *AppSettings)) (was, now AppSettings) {
	settingsMu.Lock()
	was = appSettings
	now = was
	change(&now)
	keepProgramOwned(&now, was)
	sanitizeTestURLs(&now, was)
	sanitizeBackground(&now, was)
	sanitizeSettings(&now)
	appSettings = now
	settingsMu.Unlock()
	saveSettings()
	// Opening/closing the log file is a side effect of the save, not of a
	// connection — apply it here so the toggle takes effect immediately.
	SetFileLogging(now.LogToFile)
	broadcastSettings(now)
	if state.conn.compareSettings() {
		state.broadcast(SSEEvent{Type: "conn_update", Payload: state.conn.snap()})
	}
	return was, now
}

// sanitizeSettings puts right the values that cannot be used as they are given,
// by a window or by a settings file.
func sanitizeSettings(s *AppSettings) {
	sanitizeAutoSettings(s)
	sanitizeTestNumbers(s)
	sanitizeTableColumns(s)
	sanitizeTheme(s)
	// The ranking mode is the setting; the two old booleans are kept in step so a
	// downgrade lands on the nearest equivalent instead of the default.
	syncAutoRankLegacy(s)
}
