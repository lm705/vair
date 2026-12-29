package core

import "testing"

func sessionRow(info SessionInfoDTO, group, label string) (SessionFactRow, bool) {
	for i, g := range info.Groups {
		if g != group {
			continue
		}
		for _, r := range info.Rows[i] {
			if r.Label == label {
				return r, true
			}
		}
	}
	return SessionFactRow{}, false
}

func hasGroup(info SessionInfoDTO, group string) bool {
	for _, g := range info.Groups {
		if g == group {
			return true
		}
	}
	return false
}

// A proxy session is described as a proxy session: its kill-switch, where its
// names are resolved — not the TUN stack, MTU and DNS protection.
func TestTheSessionPanelDescribesProxyMode(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.SelectedMode, s.ProxyKillSwitch, s.KillSwitch = "proxy", true, true
	})
	info := SessionInfo()
	if hasGroup(info, "Tunnel") {
		t.Error("a proxy view shows the Tunnel group")
	}
	if r, ok := sessionRow(info, "Protection", "Kill-switch (proxy)"); !ok || r.Value != "on" {
		t.Errorf("proxy kill-switch row %+v %v", r, ok)
	}
	if r, ok := sessionRow(info, "DNS", "Sites through the proxy"); !ok || r.Value != "the VPN server" {
		t.Errorf("proxy DNS row %+v %v", r, ok)
	}
	if _, ok := sessionRow(info, "DNS", "Leak protection"); ok {
		t.Error("a proxy view shows TUN DNS leak protection")
	}
}

// The TUN kill-switch does nothing without DNS leak protection; the panel says
// "off" with the reason instead of "on".
func TestTheSessionPanelSaysWhenTheKillSwitchCannotWork(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.SelectedMode, s.KillSwitch, s.DNSLeakProtection = "tun", true, false
	})
	r, ok := sessionRow(SessionInfo(), "Tunnel", "Kill-switch")
	if !ok || r.Value != "off" || r.Note != ksNeedsLeakProtection {
		t.Errorf("kill-switch row %+v %v", r, ok)
	}
	withProxySettings(t, func(s *AppSettings) { s.DNSLeakProtection = true })
	if r, _ := sessionRow(SessionInfo(), "Tunnel", "Kill-switch"); r.Value != "on" || r.Note != "" {
		t.Errorf("kill-switch row with protection %+v", r)
	}
}

// "All traffic through the tunnel" only when nothing is kept out.
func TestAllTunnelledOnlyWithoutExceptions(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.RoutingMode, s.DirectDomains, s.DirectApps = "proxy_all", nil, nil
	})
	if !captureSessionFacts("").AllTunnelled {
		t.Error("proxy_all with no exceptions is not all-tunnelled")
	}
	withProxySettings(t, func(s *AppSettings) { s.DirectDomains = []string{"example.com"} })
	if captureSessionFacts("").AllTunnelled {
		t.Error("a site kept out still reads as all-tunnelled")
	}
	withProxySettings(t, func(s *AppSettings) { s.DirectDomainsDisabled = true })
	if !captureSessionFacts("").AllTunnelled {
		t.Error("a disabled list still counts as an exception")
	}
	withProxySettings(t, func(s *AppSettings) { s.RoutingMode = "bypass_countries" })
	if captureSessionFacts("").AllTunnelled {
		t.Error("a bypass mode reads as all-tunnelled")
	}
}

// With nothing connected there is nothing to measure.
func TestPingLiveNeedsAConnection(t *testing.T) {
	if PingLive() != -1 {
		t.Error("PingLive measured with nothing connected")
	}
}

// The TLS fingerprint row is about the server connected to: with one that has no
// such handshake there is no row, whatever the setting says.
func TestTheSessionPanelShowsTheFingerprintThatIsSent(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) { s.SelectedMode, s.TLSFingerprint = "proxy", "firefox" })
	cm := state.conn
	cm.mu.Lock()
	prevState, prevFacts := cm.state, cm.startedWith
	cm.mu.Unlock()
	t.Cleanup(func() {
		cm.mu.Lock()
		cm.state, cm.startedWith = prevState, prevFacts
		cm.mu.Unlock()
	})
	facts := captureSessionFacts("sing-box")
	for raw, want := range map[string]string{
		"anytls://pw@192.0.2.1:443?sni=a.com":           "firefox",
		"anytls://pw@192.0.2.1:443?sni=a.com&fp=safari": "safari",
		"hysteria2://pw@192.0.2.1:443?sni=a.com":        "",
	} {
		cm.mu.Lock()
		cm.state = ConnState{Status: ConnConnected, Mode: ModeProxy, ConnRaw: raw}
		cm.startedWith = facts
		cm.mu.Unlock()
		if r, ok := sessionRow(SessionInfo(), "Connection", "TLS fingerprint (uTLS)"); ok != (want != "") || r.Value != want {
			t.Errorf("%s: row %+v %v, want %q", raw, r, ok, want)
		}
	}
}
