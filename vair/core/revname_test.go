package core

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// A reverse lookup for the "Not through Vair" table goes through the session's
// proxy port, or nowhere: never to the system's resolver.
func TestReverseLookupsGoThroughTheTunnelOrNowhere(t *testing.T) {
	state.conn.mu.Lock()
	prev := state.conn.state
	state.conn.state = ConnState{Status: ConnIdle}
	state.conn.mu.Unlock()
	prevURL := revDoHURL
	t.Cleanup(func() {
		state.conn.mu.Lock()
		state.conn.state = prev
		state.conn.mu.Unlock()
		revDoHURL = prevURL
	})

	if name, asked := reverseThroughTunnel(context.Background(), "1.2.3.4"); asked || name != "" {
		t.Fatalf("with no session: %q asked=%v — nothing may be sent", name, asked)
	}

	// The proxy: it must be what the question reaches, as a proxied (absolute)
	// request for the DoH address.
	var got string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.String()
		w.Header().Set("Content-Type", "application/dns-json")
		w.Write([]byte(`{"Answer":[{"type":12,"data":"host.example."}]}`))
	}))
	defer proxy.Close()
	_, portS, _ := net.SplitHostPort(proxy.Listener.Addr().String())
	port, _ := strconv.Atoi(portS)
	revDoHURL = "http://doh.invalid/dns-query"
	state.conn.mu.Lock()
	state.conn.state = ConnState{Status: ConnConnected, Mode: ModeProxy, SrcFetchPort: port}
	state.conn.mu.Unlock()

	name, asked := reverseThroughTunnel(context.Background(), "1.2.3.4")
	if !asked || name != "host.example" {
		t.Fatalf("through the session: %q asked=%v", name, asked)
	}
	if got != "http://doh.invalid/dns-query?name=4.3.2.1.in-addr.arpa&type=PTR" {
		t.Fatalf("the proxy saw %q", got)
	}

	// A TUN session is not asked through: that table exists in proxy mode only.
	state.conn.mu.Lock()
	state.conn.state = ConnState{Status: ConnConnected, Mode: ModeTUN}
	state.conn.mu.Unlock()
	if _, asked := reverseThroughTunnel(context.Background(), "1.2.3.4"); asked {
		t.Fatal("asked in a TUN session")
	}
}

func TestReverseArpa(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3.4":     "4.3.2.1.in-addr.arpa",
		"2001:db8::1": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
	} {
		if got, err := reverseArpa(in); err != nil || got != want {
			t.Errorf("reverseArpa(%s) = %q %v, want %q", in, got, err, want)
		}
	}
}
