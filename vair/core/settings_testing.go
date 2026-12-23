package core

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Settings: what the tests ask, and how many at a time.

const (
	defaultPingConcurrency  = 10
	defaultSpeedConcurrency = 5
	// The check IP services limit how often one address may ask, and every
	// check through the same server asks from the same address.
	defaultExitConcurrency = 5
	// Each test runs an engine process of its own (about 18 MB): a high value
	// costs processor and memory, and the description says so. The ceilings
	// are the user's to choose within these bounds.
	maxPingConcurrency  = 200
	maxSpeedConcurrency = 100
	maxExitConcurrency  = 50
)

// currentPingConcurrency returns the user's chosen ping concurrency, clamped
// to [1, maxPingConcurrency]. Used by runPingAll instead of a const so the
// setting is honored without a restart.
func currentPingConcurrency() int {
	settingsMu.RLock()
	n := appSettings.PingConcurrency
	settingsMu.RUnlock()
	if n <= 0 {
		return defaultPingConcurrency
	}
	if n > maxPingConcurrency {
		return maxPingConcurrency
	}
	return n
}

// currentExitConcurrency is how many exit IP checks IP ALL runs at once,
// clamped to [1, maxExitConcurrency].
func currentExitConcurrency() int {
	settingsMu.RLock()
	n := appSettings.ExitConcurrency
	settingsMu.RUnlock()
	if n <= 0 {
		return defaultExitConcurrency
	}
	if n > maxExitConcurrency {
		return maxExitConcurrency
	}
	return n
}

// currentSpeedConcurrency mirrors currentPingConcurrency for speed tests.
// The default is lower (5) because each speed test holds a full data
// transfer for several seconds — running 200 in parallel saturates anything.
func currentSpeedConcurrency() int {
	settingsMu.RLock()
	n := appSettings.SpeedConcurrency
	settingsMu.RUnlock()
	if n <= 0 {
		return defaultSpeedConcurrency
	}
	if n > maxSpeedConcurrency {
		return maxSpeedConcurrency
	}
	return n
}

// currentPingURL returns the URL used by the ping test. Falls back to the
// built-in default if the user hasn't picked one. Read at every call so
// changes apply without a restart.
func currentPingURL() string {
	settingsMu.RLock()
	u := strings.TrimSpace(appSettings.PingTestURL)
	settingsMu.RUnlock()
	if u == "" {
		return pingTestURLDefault
	}
	return u
}

// validTestURL accepts what the tests can request: an http or https address
// with a host. Anything else failed every configuration it was used for — a
// missing scheme marked a whole tab "failed", where "Delete failed" would have
// removed working configurations — or, when it did not parse at all, stopped
// the program in the middle of PING ALL.
func validTestURL(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

// sanitizeTestURLs keeps a settings save from storing a test address that
// cannot be requested: such a value is not saved and the one before it stays.
// Blank means the default; the fallback also takes its "__none" switch.
func sanitizeTestURLs(s *AppSettings, cur AppSettings) {
	fix := func(v *string, old string) {
		t := strings.TrimSpace(*v)
		switch {
		case t == "", t == "__none" && v == &s.SpeedTestURLFallback:
			*v = t
		case validTestURL(t):
			*v = t
		default:
			*v = old
		}
	}
	fix(&s.PingTestURL, cur.PingTestURL)
	fix(&s.SpeedTestURL, cur.SpeedTestURL)
	fix(&s.SpeedTestURLFallback, cur.SpeedTestURLFallback)
	fix(&s.CheckIPURL, cur.CheckIPURL)
	fix(&s.TunnelCheckURL, cur.TunnelCheckURL)
}

// currentSpeedURL returns the URL used by the speed test.
func currentSpeedURL() string {
	settingsMu.RLock()
	u := strings.TrimSpace(appSettings.SpeedTestURL)
	settingsMu.RUnlock()
	if u == "" {
		return speedTestURLDefault
	}
	return u
}

// speedFallbackDefaultURL is the fallback speed-test endpoint used when the
// user hasn't changed the setting (CacheFly). The fallback is on by default —
// it kicks in only when the primary URL returns HTTP 429.
const speedFallbackDefaultURL = "http://cachefly.cachefly.net/100mb.test"

// currentSpeedFallbackURL returns the fallback speed-test URL. The stored
// value distinguishes three cases: "__none" → fallback explicitly disabled
// (returns ""), "" / unset → the CacheFly default (on by default), anything
// else → that custom/preset URL.
func currentSpeedFallbackURL() string {
	settingsMu.RLock()
	u := strings.TrimSpace(appSettings.SpeedTestURLFallback)
	settingsMu.RUnlock()
	switch u {
	case "__none":
		return ""
	case "":
		return speedFallbackDefaultURL
	}
	return u
}

// speedFallbackOn reports whether an HTTP status from the primary speed URL
// sends the test to the fallback, by the SpeedFallbackOn list.
func speedFallbackOn(status int) bool {
	if status <= 0 {
		return false
	}
	settingsMu.RLock()
	spec := appSettings.SpeedFallbackOn
	settingsMu.RUnlock()
	match, ok := parseStatusSet(spec)
	if !ok {
		return status == 429
	}
	return match(status)
}

// parseStatusSet reads a list of HTTP statuses: codes ("429"), ranges
// ("500-599") and classes ("5xx"), separated by commas, semicolons or spaces.
// Tokens that are none of these are skipped; ok is false when nothing usable
// is left, and the caller falls back to its default.
func parseStatusSet(spec string) (match func(int) bool, ok bool) {
	type span struct{ lo, hi int }
	var spans []span
	for _, tok := range strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	}) {
		tok = strings.ToLower(strings.TrimSpace(tok))
		switch {
		case len(tok) == 3 && tok[1:] == "xx" && tok[0] >= '1' && tok[0] <= '5':
			base := int(tok[0]-'0') * 100
			spans = append(spans, span{base, base + 99})
		case strings.Contains(tok, "-"):
			a, b, _ := strings.Cut(tok, "-")
			lo, e1 := strconv.Atoi(a)
			hi, e2 := strconv.Atoi(b)
			if e1 == nil && e2 == nil && lo >= 100 && hi <= 599 && lo <= hi {
				spans = append(spans, span{lo, hi})
			}
		default:
			if n, err := strconv.Atoi(tok); err == nil && n >= 100 && n <= 599 {
				spans = append(spans, span{n, n})
			}
		}
	}
	if len(spans) == 0 {
		return nil, false
	}
	return func(code int) bool {
		for _, s := range spans {
			if code >= s.lo && code <= s.hi {
				return true
			}
		}
		return false
	}, true
}

// Sane bounds for the two test-duration knobs. The lower bounds protect
// the tests from being so short they always fail (one round-trip needs at
// least a few hundred ms over a real proxy chain). The upper bounds keep
// "ping all" / "speed all" from blocking forever on dead servers.
const (
	minPingTimeoutMs    = 200
	maxPingTimeoutMs    = 10000
	minSpeedDurationSec = 1
	maxSpeedDurationSec = 60
	// Warm-up can legitimately take longer than a ping round (it includes the
	// full TCP + TLS/Reality handshake), so its upper bound is higher.
	minWarmupTimeoutMs = 200
	maxWarmupTimeoutMs = 20000
)

// currentPingTimeout returns the per-round ping timeout. Zero / unset /
// out-of-range falls back to the compile-time pingTimeout default. Same
// value is used for the warm-up ping inside speed tests, so changing it
// affects both ping-only and ping→speed flows.
func currentPingTimeout() time.Duration {
	settingsMu.RLock()
	ms := appSettings.PingTimeoutMs
	settingsMu.RUnlock()
	if ms < minPingTimeoutMs || ms > maxPingTimeoutMs {
		return pingTimeout
	}
	return time.Duration(ms) * time.Millisecond
}

// currentWarmupTimeout returns the warm-up request timeout — the un-measured
// priming request that establishes the tunnel before the timed ping rounds.
// Zero / unset / out-of-range falls back to the compile-time warmupTimeout
// default (4 s). Raising this is the fix for "slow to connect but works"
// configs: a server with a long handshake is alive, and a tight warm-up here
// marks it "timeout".
func currentWarmupTimeout() time.Duration {
	settingsMu.RLock()
	ms := appSettings.WarmupTimeoutMs
	settingsMu.RUnlock()
	if ms < minWarmupTimeoutMs || ms > maxWarmupTimeoutMs {
		return warmupTimeout
	}
	return time.Duration(ms) * time.Millisecond
}

// currentSpeedDuration returns the speed-test download window. Zero / unset
// / out-of-range falls back to the compile-time speedDuration default.
func currentSpeedDuration() time.Duration {
	settingsMu.RLock()
	s := appSettings.SpeedDurationSec
	settingsMu.RUnlock()
	if s < minSpeedDurationSec || s > maxSpeedDurationSec {
		return speedDuration
	}
	return time.Duration(s) * time.Second
}

// currentCheckIPURL is the address the "check IP" button asks, and
// checkIPHost the hostname inside it.
//
// The hostname matters beyond the request: in the bypass routing modes that
// send most traffic direct, this one host is forced through the tunnel, or the
// button would cheerfully report the address the VPN is not using. Change the
// service and that rule has to follow it, which is why the host is derived from
// the URL rather than written down twice.
func currentCheckIPURL() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.checkIPURL()
}

func (s *AppSettings) checkIPURL() string {
	if u := strings.TrimSpace(s.CheckIPURL); u != "" {
		return u
	}
	return checkIPURLDefault
}

func (s *AppSettings) checkIPHost() string {
	u := s.checkIPURL()
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	if h, _, err := net.SplitHostPort(u); err == nil {
		u = h
	}
	if u == "" {
		return checkExitHost
	}
	return u
}
