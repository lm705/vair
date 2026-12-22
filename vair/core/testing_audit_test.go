package core

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A test address that cannot be requested is not saved: one without a scheme
// failed every configuration, and one that did not parse stopped the program.
func TestTestAddressesAreChecked(t *testing.T) {
	for _, ok := range []string{
		"https://www.gstatic.com/generate_204",
		"http://cachefly.cachefly.net/100mb.test",
		"https://ipwho.is/",
		"http://127.0.0.1:18300/f",
	} {
		if !validTestURL(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{
		"gstatic.com/generate_204",
		"https://www.gstatic .com/generate_204",
		"http://[::1",
		"ftp://example.com/file",
		"https://",
		"abc",
	} {
		if validTestURL(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	cur := AppSettings{PingTestURL: "https://www.google.com/generate_204", CheckIPURL: "https://ipinfo.io/json"}
	s := AppSettings{
		PingTestURL:          "gstatic.com/generate_204",
		SpeedTestURL:         "",
		SpeedTestURLFallback: "__none",
		CheckIPURL:           "https://ip api.com/json",
	}
	sanitizeTestURLs(&s, cur)
	if s.PingTestURL != cur.PingTestURL || s.CheckIPURL != cur.CheckIPURL {
		t.Errorf("a refused value replaced the saved one: %q %q", s.PingTestURL, s.CheckIPURL)
	}
	if s.SpeedTestURL != "" || s.SpeedTestURLFallback != "__none" {
		t.Errorf("the default and the no-fallback switch were not kept: %q %q", s.SpeedTestURL, s.SpeedTestURLFallback)
	}
}

// A stored address from before the check makes the ping fail with a reason;
// it used to hand a nil request on and crash PING ALL.
func TestAnUnparseablePingAddressFailsTheTestOnly(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) { s.PingTestURL = "https://www.gstatic .com/generate_204" })
	_, err := measurePing(&http.Transport{}, nil)
	if err == nil || !strings.Contains(err.Error(), "ping URL") {
		t.Errorf("err %v, want one about the ping URL", err)
	}
}

// The single-row buttons gave up after fixed 20 and 25 seconds. Their limit
// now grows with the settings that make a test longer.
func TestSingleTestsWaitAsLongAsTheSettingsAsk(t *testing.T) {
	withProxySettings(t, func(s *AppSettings) { s.SpeedDurationSec, s.WarmupTimeoutMs = 30, 20000 })
	if b := speedTestBudget(); b < 50*time.Second {
		t.Errorf("speed budget %s for a 30 s test after a 20 s warm-up", b)
	}
	if b := pingTestBudget(); b < 24*time.Second {
		t.Errorf("ping budget %s after a 20 s warm-up", b)
	}
}

// The column says MB/s; the figure is decimal megabytes.
func TestSpeedIsInDecimalMegabytes(t *testing.T) {
	if bytesPerMB != 1e6 {
		t.Errorf("bytesPerMB %v", bytesPerMB)
	}
}
