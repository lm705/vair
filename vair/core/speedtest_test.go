package core

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A test file that answers with an HTTP error is not the configuration
// failing: the answer came back through the tunnel. The rate limit public test
// files hand out to a whole tab tested in a row is the common case, and marking
// those rows failed let "Delete failed" remove working configurations.
func TestAnHTTPErrorFromTheTestFileIsNotAFailedConfig(t *testing.T) {
	var fileHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/limited":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/down":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/file":
			fileHits++
			w.Write(make([]byte, 512*1024)) //nolint:errcheck
		}
	}))
	defer srv.Close()

	settingsMu.Lock()
	prev := appSettings
	appSettings.SpeedDurationSec = 1
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	set := func(main, fallback string) {
		settingsMu.Lock()
		appSettings.SpeedTestURL = main
		appSettings.SpeedTestURLFallback = fallback
		settingsMu.Unlock()
	}
	tr := &http.Transport{}

	// A rate limit with the retry on: the second file is measured instead.
	set(srv.URL+"/limited", srv.URL+"/file")
	if _, err := measureSpeed(context.Background(), tr, nil); err != nil || fileHits != 1 {
		t.Fatalf("429 with a fallback: err %v, fallback hits %d; want a measurement from the fallback", err, fileHits)
	}

	// The retry off, or another error: no measurement, and it says why.
	for _, c := range []struct {
		main string
		code int
	}{{"/limited", 429}, {"/down", 503}} {
		set(srv.URL+c.main, "__none")
		_, err := measureSpeed(context.Background(), tr, nil)
		if got := testFileStatus(err); got != c.code {
			t.Errorf("%s: test file status %d (err %v), want %d", c.main, got, err, c.code)
		}
		if err == nil || err.Error() != fmt.Sprintf("HTTP %d", c.code) {
			t.Errorf("%s: error text %v, want HTTP %d — it is what the speed column shows", c.main, err, c.code)
		}
	}

	// A connection that fails is still a failure.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	dead := srv2.URL
	srv2.Close()
	set(dead+"/file", "__none")
	if _, err := measureSpeed(context.Background(), tr, nil); err == nil || testFileStatus(err) != 0 {
		t.Errorf("unreachable test file: err %v, want a connect failure, not a test-file answer", err)
	}
}

func TestDeleteFailedCountsWhatItRemoves(t *testing.T) {
	const tab = "tab-count-test"
	entries := []*ConfigEntry{
		entryOf(EntryData{PingStatus: StatusOK, SpeedStatus: StatusOK}),
		entryOf(EntryData{PingStatus: StatusFailed, SpeedStatus: StatusSkipped}),
		entryOf(EntryData{PingStatus: StatusOK, SpeedStatus: StatusFailed}),
		// The test file refused: no speed, and not a failure.
		entryOf(EntryData{PingStatus: StatusOK, SpeedStatus: StatusSkipped, SpeedErr: "HTTP 429"}),
	}
	state.mu.Lock()
	prev, had := state.tabEntries[tab]
	state.tabEntries[tab] = entries
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		if had {
			state.tabEntries[tab] = prev
		} else {
			delete(state.tabEntries, tab)
		}
		state.mu.Unlock()
	}()
	if n := failedCount(tab); n != 2 {
		t.Errorf("failedCount = %d, want 2: a failed ping and a failed speed test", n)
	}
	if n := failedCount("main"); n != 0 {
		t.Errorf("failedCount(main) = %d, want 0: Delete failed does nothing there", n)
	}
}

func TestTheFallbackStatusList(t *testing.T) {
	for _, c := range []struct {
		spec string
		yes  []int
		no   []int
	}{
		{"", []int{429}, []int{403, 503}}, // the default
		{"429, 403", []int{429, 403}, []int{404, 503}},
		{"429;5xx", []int{429, 500, 503, 599}, []int{499, 403}},
		{"500-504 429", []int{500, 504, 429}, []int{505, 403}},
		{"nonsense, 99, 700", []int{429}, []int{503}}, // nothing usable: the default
		{"4XX", []int{400, 429, 499}, []int{500}},
	} {
		settingsMu.Lock()
		prev := appSettings.SpeedFallbackOn
		appSettings.SpeedFallbackOn = c.spec
		settingsMu.Unlock()
		for _, code := range c.yes {
			if !speedFallbackOn(code) {
				t.Errorf("%q: %d should send the test to the fallback", c.spec, code)
			}
		}
		for _, code := range c.no {
			if speedFallbackOn(code) {
				t.Errorf("%q: %d should not", c.spec, code)
			}
		}
		if speedFallbackOn(0) {
			t.Errorf("%q: a connection failure (no status) must never go to the fallback", c.spec)
		}
		settingsMu.Lock()
		appSettings.SpeedFallbackOn = prev
		settingsMu.Unlock()
	}
}

// A status the user listed sends the test to the second file.
func TestAListedStatusUsesTheFallback(t *testing.T) {
	var fileHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/down":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/file":
			fileHits++
			w.Write(make([]byte, 512*1024)) //nolint:errcheck
		}
	}))
	defer srv.Close()
	settingsMu.Lock()
	prev := appSettings
	appSettings.SpeedDurationSec = 1
	appSettings.SpeedTestURL = srv.URL + "/down"
	appSettings.SpeedTestURLFallback = srv.URL + "/file"
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
	}()
	tr := &http.Transport{}
	if _, err := measureSpeed(context.Background(), tr, nil); testFileStatus(err) != 503 || fileHits != 0 {
		t.Fatalf("503 with the default list: err %v, fallback hits %d; want no retry", err, fileHits)
	}
	settingsMu.Lock()
	appSettings.SpeedFallbackOn = "429, 5xx"
	settingsMu.Unlock()
	if _, err := measureSpeed(context.Background(), tr, nil); err != nil || fileHits != 1 {
		t.Errorf("503 with 5xx listed: err %v, fallback hits %d; want a measurement from the fallback", err, fileHits)
	}
}
