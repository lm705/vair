package core

import (
	"net"
	"testing"
	"time"
)

func shareConnection(t *testing.T, on bool) {
	prev := uplinkForwards
	uplinkForwards = func() (bool, bool) { return on, true }
	t.Cleanup(func() { uplinkForwards = prev })
}

// The panel says what the tunnel of a computer that shares its connection does,
// not what the settings ask for.
func TestThePanelSaysWhySharingSendsEverythingThroughTheVPN(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) {
		s.RoutingMode, s.DirectDomains, s.DNSLeakProtection = "only_blocked", []string{"example.com"}, false
	})
	shareConnection(t, true)
	session := tunSession()
	if !session.Shared || session.Mode != "proxy_all" || len(session.Direct) > 0 {
		t.Fatalf("the tunnel is built as an ordinary one: %+v", session)
	}
	if proxySession("xray").Shared {
		t.Error("a proxy session has no tunnel to fall back into")
	}
	facts := tunFacts(session, "sing-box")
	state.conn.goesUp(ConnState{Mode: ModeTUN}, sessionParts{}, facts)
	defer stopConnection("")
	r, _ := sessionRow(SessionInfo(), "Routing", "Mode")
	if r.Value != "proxy_all" || r.Now != "only_blocked" || r.Note != sharedNote {
		t.Errorf("the mode's row: %+v", r)
	}
	if !state.conn.snap().AllRouted {
		t.Error("everything goes through the VPN, and the connection bar does not say so")
	}

	shareConnection(t, false)
	if s := tunSession(); s.Shared || s.Mode != "only_blocked" {
		t.Errorf("without sharing: %+v", s)
	}
}

// Sharing that starts while a tunnel is up: the tunnel is made again, once.
func TestATunnelIsMadeAgainWhenSharingStarts(t *testing.T) {
	old := tunWatchEvery
	tunWatchEvery = 20 * time.Millisecond
	defer func() { tunWatchEvery = old }()
	var there string // stands in for the tunnel's adapter
	if all, err := net.Interfaces(); err != nil || len(all) == 0 {
		t.Skip("no network interfaces")
	} else {
		there = all[0].Name
	}

	withFakeEngines(t, fakeLink(fakeWorks, "works"))
	if !connectNow(plan(t, ModeProxy, 0)) {
		t.Fatalf("not connected: %s", state.conn.snap().ErrMsg)
	}
	first := state.conn.snap().Session
	watchSession(state.conn, first, nil, there)
	time.Sleep(100 * time.Millisecond)
	if now := state.conn.snap().Session; now != first {
		t.Fatal("made again with nothing shared")
	}

	shareConnection(t, true)
	for deadline := time.Now().Add(8 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		cs := state.conn.snap()
		if cs.Session > first && cs.Status == ConnConnected && !cs.Checking {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("still the session from before the sharing: %+v", cs)
		}
	}
}
