package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The row's IP button and the connection bar read the check IP service the
// same way: through whatever transport they are handed.
func TestFetchExitReadsTheService(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"203.0.113.7","country":"Germany","country_code":"DE","city":"Frankfurt","connection":{"isp":"Example Net"}}`))
	}))
	defer srv.Close()
	settingsMu.Lock()
	prev := appSettings.CheckIPURL
	appSettings.CheckIPURL = srv.URL
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings.CheckIPURL = prev; settingsMu.Unlock() })

	info := fetchExit(context.Background(), &http.Transport{})
	if info.Error != "" || info.IP != "203.0.113.7" || info.CountryCode != "DE" || info.Country != "Germany" || info.City != "Frankfurt" || info.ISP != "Example Net" {
		t.Fatalf("got %+v", info)
	}
}

// A service that answers with an error status is a failed check with a
// reason, not an empty address.
func TestFetchExitSaysWhyItFailed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"message":"rate limited"}`))
	}))
	defer srv.Close()
	settingsMu.Lock()
	prev := appSettings.CheckIPURL
	appSettings.CheckIPURL = srv.URL
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings.CheckIPURL = prev; settingsMu.Unlock() })

	info := fetchExit(context.Background(), &http.Transport{})
	if info.IP != "" || info.Reason != "http" || info.Error == "" {
		t.Fatalf("got %+v", info)
	}
}

// RELOAD of a tab with no subscription resets its results — the exit IP
// check with them.
func TestTabResetClearsExitIP(t *testing.T) {
	const tab = "exit-reset-test"
	e := entryOf(EntryData{Index: 0, Raw: "vless://x@1.2.3.4:443#r", ExitStatus: StatusOK, ExitIP: "203.0.113.9", ExitCC: "DE", ExitCountry: "Germany", ExitCity: "Berlin", ExitISP: "Net"})
	state.mu.Lock()
	prev := state.tabEntries[tab]
	state.tabEntries[tab] = []*ConfigEntry{e}
	state.mu.Unlock()
	t.Cleanup(func() {
		state.mu.Lock()
		if prev == nil {
			delete(state.tabEntries, tab)
		} else {
			state.tabEntries[tab] = prev
		}
		state.mu.Unlock()
	})
	resetTabResultsMem(tab)
	if g := e.snap(); g.ExitStatus != "" || g.ExitIP != "" || g.ExitCC != "" || g.ExitCountry != "" || g.ExitCity != "" || g.ExitISP != "" || g.ExitErr != "" {
		t.Fatalf("after the reset: %+v", g)
	}
}

// A cancelled check ends its request at once instead of waiting out the
// service: RELOAD waits for the checks in flight before it clears the tab.
func TestFetchExitStopsOnCancel(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}))
	defer srv.Close()
	defer close(release)
	settingsMu.Lock()
	prev := appSettings.CheckIPURL
	appSettings.CheckIPURL = srv.URL
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings.CheckIPURL = prev; settingsMu.Unlock() })

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	info := fetchExit(ctx, &http.Transport{})
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("a cancelled check took %v", took)
	}
	if info.IP != "" || info.Error == "" {
		t.Fatalf("got %+v", info)
	}
}
