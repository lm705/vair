package core

import (
	"net"
	"strings"
)

// Settings: the local proxy and remote access.

// currentProxyPorts is proxyPorts for the settings as they are now, with a line
// in the log when what is set cannot be used.
func currentProxyPorts() (httpPort, socksPort int) {
	s := settingsNow()
	hp, sp, ok := s.proxyPorts()
	if !ok {
		vlog("warning", "proxy ports %d/%d cannot be used (out of range, equal, or taken by remote access) — using %d/%d", s.HttpPort, s.SocksPort, hp, sp)
	}
	return hp, sp
}

// proxyPorts returns the local HTTP/SOCKS proxy listen ports, falling back to
// the built-in defaults for unset/invalid values; ok is false when a port that
// was set is not the one used. The two are different, and neither is taken by
// Vair itself. Read on every connect, so a change applies on the next one.
func (s *AppSettings) proxyPorts() (hp, sp int, ok bool) {
	// Not the remote-access port: that listener is up from the start, and a
	// proxy on the same port could not bind.
	valid := func(p int) bool { return p >= 1 && p <= 65535 && p != webPort && p != s.RemotePort }
	// A default can be the remote-access port too.
	usual := func(p, other int) int {
		for !valid(p) || p == other {
			p++
		}
		return p
	}
	hp, sp = s.HttpPort, s.SocksPort
	if !valid(hp) {
		hp = usual(connHTTPPort, 0)
	}
	if !valid(sp) {
		sp = usual(connSOCKSPort, hp)
	}
	if hp == sp { // can't share one port
		hp = usual(connHTTPPort, 0)
		sp = usual(connSOCKSPort, hp)
	}
	return hp, sp, (s.HttpPort == 0 || s.HttpPort == hp) && (s.SocksPort == 0 || s.SocksPort == sp)
}

func proxyBindHost() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.proxyBind()
}

// proxyBind is the address the HTTP/SOCKS proxy listeners bind to, from the
// ProxyBind setting (with the legacy ProxyAllowLAN bool migrated in). An unset
// value or an unparseable custom address falls back to 127.0.0.1 (local only).
// Read on every connect, so a change applies on the next one.
func (s *AppSettings) proxyBind() string {
	b := strings.TrimSpace(s.ProxyBind)
	if b == "" {
		if s.ProxyAllowLAN { // migrate old "allow LAN" toggle
			return "0.0.0.0"
		}
		return "127.0.0.1"
	}
	if net.ParseIP(b) == nil { // custom address must be a valid IP
		return "127.0.0.1"
	}
	return b
}

// RemoteConfig returns whether LAN remote control is enabled and its token.
func RemoteConfig() (enabled bool, token string) {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.RemoteEnabled, appSettings.RemoteToken
}

// EnsureRemoteToken returns the remote-access token, generating and persisting a
// fresh random one the first time (so enabling remote access always has a
// secret to gate on). Idempotent.
func EnsureRemoteToken() string {
	settingsMu.Lock()
	tok := appSettings.RemoteToken
	if tok != "" {
		settingsMu.Unlock()
		return tok
	}
	tok = randomHex(16)
	appSettings.RemoteToken = tok
	settingsMu.Unlock()
	saveSettings()
	return tok
}

// RemotePortSetting returns the user-configured remote port (0 = use default).
func RemotePortSetting() int {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	if p := appSettings.RemotePort; p > 0 && p < 65536 {
		return p
	}
	return 0
}

// RegenerateRemoteToken replaces the remote-access token with a fresh random
// one (invalidating every existing link/QR/cookie) and returns it.
func RegenerateRemoteToken() string {
	settingsMu.Lock()
	appSettings.RemoteToken = randomHex(16)
	tok := appSettings.RemoteToken
	settingsMu.Unlock()
	saveSettings()
	return tok
}

func noSystemProxyEnabled() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.NoSystemProxy
}

// proxyHttpCreds returns the username/password the user-facing HTTP proxy
// requires as set now (httpLogin), "" and "" with HTTP auth off.
func proxyHttpCreds() (user, pass string) {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	l := appSettings.httpLogin()
	return l.User, l.Pass
}
