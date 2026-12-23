package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// An engine that cannot carry a plain-http request answers it itself, on the
// local port, in a millisecond — xray with 503, sing-box with 502. That is an
// answer, not a round trip: the ping must fail, not show the configuration
// alive with the fastest time in the table.
func TestPingDoesNotCountTheEnginesOwnErrorPage(t *testing.T) {
	cases := []struct {
		name   string
		code   int
		counts bool
	}{
		{"xray's answer for a dead server", http.StatusServiceUnavailable, false},
		{"sing-box's answer for a dead server", http.StatusBadGateway, false},
		{"gateway timeout", http.StatusGatewayTimeout, false},
		{"the target's 204", http.StatusNoContent, true},
		{"the target's 200", http.StatusOK, true},
		// A redirect or a refusal from the far end still came through the
		// tunnel; the AUTO probe draws the same line.
		{"the target's redirect", http.StatusFound, true},
		{"the target's 404", http.StatusNotFound, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Stands in for the engine's HTTP inbound: Go sends it the absolute
			// URL of the ping address, as it would the engine.
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.code)
			}))
			defer proxy.Close()
			settingsMu.Lock()
			saved := appSettings
			appSettings.PingTestURL = "http://ping.invalid/generate_204"
			settingsMu.Unlock()
			t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
			pu, _ := url.Parse(proxy.URL)
			tr := &http.Transport{Proxy: http.ProxyURL(pu)}
			defer tr.CloseIdleConnections()
			d, err := measurePing(context.Background(), tr)
			if c.counts {
				if err != nil || d < 0 {
					t.Fatalf("HTTP %d: ping %d, %v — want a measurement", c.code, d, err)
				}
				return
			}
			if err == nil || d >= 0 {
				t.Fatalf("HTTP %d: ping %d, %v — want a failure", c.code, d, err)
			}
			if !strings.Contains(err.Error(), "did not carry") {
				t.Errorf("error %q does not say what happened", err)
			}
		})
	}
}
