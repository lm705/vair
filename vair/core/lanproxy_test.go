package core

import (
	"net/http"
	"testing"
)

// TestSharedTransportAuth: the proxy URL carries Basic-auth credentials only
// when they're supplied (the live-connection probe needs them once HTTP-auth is
// on; the throwaway test proxies pass "" and stay open).
func TestSharedTransportAuth(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.com", nil)

	tr := makeSharedTransport(10819, "", "")
	u, _ := tr.Proxy(req)
	if u == nil || u.User != nil {
		t.Fatalf("no-cred transport must not carry userinfo, got %v", u)
	}

	tr = makeSharedTransport(10819, "bob", "hunter2")
	u, _ = tr.Proxy(req)
	if u == nil || u.User == nil {
		t.Fatalf("cred transport must carry userinfo, got %v", u)
	}
	pw, _ := u.User.Password()
	if u.User.Username() != "bob" || pw != "hunter2" {
		t.Fatalf("userinfo = %v, want bob:hunter2", u.User)
	}
}

// TestLanProxyInbounds covers the TUN-mode "share proxy over LAN" inbounds:
// off by default; when on, HTTP+SOCKS are exposed on the Proxy-access address
// and each honours its OWN user-facing auth toggle (open when off, the
// configured login/password when on) — the same credentials the user enters in
// Settings → Security and in a phone's proxy config.
func TestLanProxyInbounds(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() }()

	set := func(mut func(*AppSettings)) {
		settingsMu.Lock()
		mut(&appSettings)
		settingsMu.Unlock()
	}

	// OFF (default) → no extra inbounds.
	set(func(s *AppSettings) { s.TunShareProxy = false })
	if got := lanProxyInbounds(); got != nil {
		t.Fatalf("toggle off: expected nil inbounds, got %v", got)
	}

	// ON + LAN bind, both auth toggles OFF → HTTP + SOCKS on 0.0.0.0, neither
	// carries auth (an open relay on the LAN, the historical HTTP behaviour, now
	// symmetric for SOCKS instead of a hidden random password).
	set(func(s *AppSettings) {
		s.TunShareProxy = true
		s.ProxyBind = "0.0.0.0"
		s.HttpPort = 10819
		s.SocksPort = 10818
		s.HttpAuth = false
		s.SocksAuth = false
	})
	got := lanProxyInbounds()
	if len(got) != 2 {
		t.Fatalf("toggle on: expected 2 inbounds, got %d", len(got))
	}
	http := got[0].(map[string]interface{})
	socks := got[1].(map[string]interface{})
	if http["type"] != "http" || http["listen"] != "0.0.0.0" || http["listen_port"] != 10819 {
		t.Fatalf("http inbound wrong: %v", http)
	}
	if socks["type"] != "socks" || socks["listen"] != "0.0.0.0" || socks["listen_port"] != 10818 {
		t.Fatalf("socks inbound wrong: %v", socks)
	}
	if _, ok := http["users"]; ok {
		t.Fatalf("auth off: http inbound must not carry users")
	}
	if _, ok := socks["users"]; ok {
		t.Fatalf("auth off: socks inbound must not carry users")
	}

	// SOCKS auth ON with custom creds → socks carries exactly those users; http
	// still open.
	set(func(s *AppSettings) {
		s.SocksAuth = true
		s.SocksUser = "alice"
		s.SocksPass = "s3cret"
	})
	got = lanProxyInbounds()
	socks = got[1].(map[string]interface{})
	http = got[0].(map[string]interface{})
	assertUsers(t, "socks", socks, "alice", "s3cret")
	if _, ok := http["users"]; ok {
		t.Fatalf("http must stay open while only SOCKS auth is on")
	}

	// HTTP auth ON with custom creds → http carries those users too.
	set(func(s *AppSettings) {
		s.HttpAuth = true
		s.HttpUser = "bob"
		s.HttpPass = "hunter2"
	})
	got = lanProxyInbounds()
	http = got[0].(map[string]interface{})
	socks = got[1].(map[string]interface{})
	assertUsers(t, "http", http, "bob", "hunter2")
	assertUsers(t, "socks", socks, "alice", "s3cret")
}

func assertUsers(t *testing.T, tag string, inbound map[string]interface{}, wantUser, wantPass string) {
	t.Helper()
	users, ok := inbound["users"].([]interface{})
	if !ok || len(users) != 1 {
		t.Fatalf("%s: expected 1 auth user, got %v", tag, inbound["users"])
	}
	u := users[0].(map[string]interface{})
	if u["username"] != wantUser || u["password"] != wantPass {
		t.Fatalf("%s: users = %v, want {%s,%s}", tag, u, wantUser, wantPass)
	}
}

// TestProxyHttpCreds mirrors the SOCKS-creds behaviour: off → empty; on → the
// configured values (random fallback only when a field is blank).
func TestProxyHttpCreds(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() }()

	settingsMu.Lock()
	appSettings.HttpAuth = false
	appSettings.HttpUser = "u"
	appSettings.HttpPass = "p"
	settingsMu.Unlock()
	if u, p := proxyHttpCreds(); u != "" || p != "" {
		t.Fatalf("auth off must yield empty creds, got %q/%q", u, p)
	}

	settingsMu.Lock()
	appSettings.HttpAuth = true
	settingsMu.Unlock()
	if u, p := proxyHttpCreds(); u != "u" || p != "p" {
		t.Fatalf("auth on must yield configured creds, got %q/%q", u, p)
	}

	// Blank field falls back to the per-launch random secret (never empty when on).
	settingsMu.Lock()
	appSettings.HttpUser = ""
	settingsMu.Unlock()
	if u, _ := proxyHttpCreds(); u == "" {
		t.Fatalf("blank user with auth on must fall back to a non-empty secret")
	}
}

// TestXrayShellHttpAuth verifies the xray HTTP inbound gets a Basic-auth account
// when credentials are supplied, and stays open otherwise.
func TestXrayShellHttpAuth(t *testing.T) {
	httpInbound := func(cfg map[string]interface{}) map[string]interface{} {
		return cfg["inbounds"].([]interface{})[0].(map[string]interface{})
	}

	open := new(Options).xrayShell(10819, 10818, Login{}, Login{})
	if _, ok := httpInbound(open)["settings"].(map[string]interface{})["accounts"]; ok {
		t.Fatalf("no creds: http inbound must not carry accounts")
	}

	authed := new(Options).xrayShell(10819, 10818, Login{User: "bob", Pass: "hunter2"}, Login{})
	accts, ok := httpInbound(authed)["settings"].(map[string]interface{})["accounts"].([]interface{})
	if !ok || len(accts) != 1 {
		t.Fatalf("with creds: expected 1 http account, got %v", httpInbound(authed)["settings"])
	}
	a := accts[0].(map[string]interface{})
	if a["user"] != "bob" || a["pass"] != "hunter2" {
		t.Fatalf("http account = %v, want {bob,hunter2}", a)
	}
}
