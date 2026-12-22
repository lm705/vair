package core

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// unusedPort is a port nobody listens on.
func unusedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// The hybrid session's own xray can ask the server without the tunnel. An
// answer there moves the fault from the server to this computer.
func TestServerAnswersAround(t *testing.T) {
	withProbeURL(t, "http://probe.invalid/generate_204")

	cm := &connManager{}
	if answered, asked := serverAnswersAround(context.Background(), cm); answered || asked {
		t.Errorf("no hop: answered=%v asked=%v, want neither", answered, asked)
	}

	cm.hopHTTPPort = unusedPort(t)
	if answered, asked := serverAnswersAround(context.Background(), cm); answered || !asked {
		t.Errorf("a hop that does not answer: answered=%v asked=%v, want asked and not answered", answered, asked)
	}

	// A fake xray: proxies get absolute-form requests, and this answers them the
	// way the check address does.
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fake.Close()
	_, portStr, _ := net.SplitHostPort(fake.Listener.Addr().String())
	cm.hopHTTPPort, _ = strconv.Atoi(portStr)
	if answered, asked := serverAnswersAround(context.Background(), cm); !answered || !asked {
		t.Errorf("a hop that answers: answered=%v asked=%v, want both", answered, asked)
	}
}

// What the check found replaces the plain "no traffic", and the kill-switch's
// half still follows it. The heads are matched by the interface
// (frontend/src/reasons.ts), so they are compared whole.
func TestTheNoTrafficMessageNamesTheCause(t *testing.T) {
	for _, tc := range []struct {
		cause noTrafficCause
		head  string
	}{
		{causeUnknown, "the tunnel started but no traffic goes through it"},
		{causeRoutedElsewhere, "the tunnel started, but Windows sends traffic past it — another VPN or a network program holds the routes"},
		{causeThisComputer, "the server answers, but programs' traffic does not get through the tunnel — an antivirus, a firewall, a DNS filter or another VPN on this computer may be in the way"},
		{causeOtherCertificate, "the server's certificate is not the one in the link (SHA-256) — it was replaced on the server, or someone on the way intercepts the connection"},
	} {
		if got := noTrafficMessageWith(ModeTUN, false, false, tc.cause); got != tc.head {
			t.Errorf("cause %d: %q, want %q", tc.cause, got, tc.head)
		}
		got := noTrafficMessageWith(ModeTUN, true, true, tc.cause)
		if tc.cause != causeUnknown && !strings.HasPrefix(got, tc.head+" — ") {
			t.Errorf("cause %d on a chain: %q lost the cause", tc.cause, got)
		}
		if !strings.Contains(got, "kill-switch") {
			t.Errorf("cause %d with a block: %q lost the kill-switch half", tc.cause, got)
		}
	}
}
