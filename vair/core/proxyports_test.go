package core

import (
	"net"
	"strings"
	"testing"
)

func withProxySettings(t *testing.T, edit func(*AppSettings)) {
	t.Helper()
	settingsMu.Lock()
	saved := appSettings
	edit(&appSettings)
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
}

// A custom address is for the other devices; this machine still reaches the
// proxy on loopback. The proxy used to listen on the custom address alone, and
// a proxy session never came up.
func TestACustomAddressListensOnLoopbackToo(t *testing.T) {
	for bind, want := range map[string]string{
		"127.0.0.1":    "127.0.0.1",
		"0.0.0.0":      "0.0.0.0",
		"192.168.0.10": "192.168.0.10 127.0.0.1",
		"fd00::5":      "fd00::5 127.0.0.1",
		"not an ip":    "127.0.0.1",
	} {
		withProxySettings(t, func(s *AppSettings) { s.ProxyBind = bind })
		if got := strings.Join(proxyListenHosts(), " "); got != want {
			t.Errorf("bind %q: listens on %q, want %q", bind, got, want)
		}
	}
}

func TestACustomAddressIsChecked(t *testing.T) {
	if got := CheckProxyBind("not an ip"); got != "invalid" {
		t.Errorf("text: %q, want invalid", got)
	}
	if got := CheckProxyBind("127.0.0.1"); got != "ok" {
		t.Errorf("loopback: %q, want ok", got)
	}
	if got := CheckProxyBind("203.0.113.77"); got != "absent" {
		t.Errorf("an address this machine does not have: %q, want absent", got)
	}
	if ip := lanIPv4(t); CheckProxyBind(ip.String()) != "ok" {
		t.Errorf("this machine's own %v is not recognised", ip)
	}
}

// A port another program holds: with only the system proxy pointed at it the
// session moves to another port (and says so); with the proxy used by hand it
// does not come up, and the error names the program. It used to move silently
// in every case, and programs set to the port went on talking to the other
// program, outside the tunnel.
func TestABusyPortIsNotTakenOverSilently(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busy := ln.Addr().(*net.TCPAddr).Port

	withProxySettings(t, func(s *AppSettings) {
		s.HttpPort, s.SocksPort, s.ProxyBind, s.NoSystemProxy = busy, 0, "127.0.0.1", false
	})
	h, _, err := claimProxyPorts()
	if err != nil || h == busy || h == 0 {
		t.Errorf("system proxy: port %d, %v — want another port", h, err)
	}

	withProxySettings(t, func(s *AppSettings) { s.HttpPort, s.SocksPort, s.NoSystemProxy = busy, 0, true })
	if _, _, err := claimProxyPorts(); err == nil || !strings.Contains(err.Error(), "is in use by") {
		t.Errorf("by hand: %v — want the connection refused with the reason", err)
	}

	withProxySettings(t, func(s *AppSettings) {
		s.HttpPort, s.SocksPort, s.NoSystemProxy, s.ProxyBind = busy, 0, false, "0.0.0.0"
	})
	if _, _, err := claimProxyPorts(); err == nil {
		t.Error("open to the LAN: the port was moved, and the devices set to it would not follow")
	}
}

// The service port asks for this session's login, and Vair's own requests send
// it. It used to accept anyone.
func TestTheServicePortHasALogin(t *testing.T) {
	cfg := map[string]interface{}{"inbounds": []interface{}{}, "routing": map[string]interface{}{"rules": []interface{}{}}}
	login := newSrcFetchLogin()
	injectSourceFetchInbound(cfg, 40001, login)
	in := cfg["inbounds"].([]interface{})[0].(map[string]interface{})
	acc, _ := in["settings"].(map[string]interface{})["accounts"].([]interface{})
	if len(acc) != 1 {
		t.Fatalf("service inbound settings = %v, want one account", in["settings"])
	}
	user := acc[0].(map[string]interface{})["user"].(string)
	u := ownProxyURL(ConnState{Status: ConnConnected, Mode: ModeProxy, SrcFetchPort: 40001, SrcFetchLogin: login, HTTPPort: 10819})
	if u == nil || u.User == nil || u.User.Username() != user || u.Port() != "40001" {
		t.Errorf("own requests go to %v, want the service port with its login", u)
	}

	sb := map[string]interface{}{"inbounds": []interface{}{}, "route": map[string]interface{}{"rules": []interface{}{}}}
	injectSourceFetchInboundSingbox(sb, 40002, login, configNode("singbox"))
	if users, _ := sb["inbounds"].([]interface{})[0].(map[string]interface{})["users"].([]interface{}); len(users) != 1 {
		t.Error("the sing-box service inbound has no login")
	}
}
