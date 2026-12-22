package core

import "testing"

// The two settings that are supposed to make the engine talk about individual
// connections have to reach the generated config, or the connections panel and
// the rule counters read a log that was never printed. The hybrid TUN builder —
// the path most configurations take — used to pin the level to "warn", which is
// exactly the level at which sing-box says nothing about a connection.
func TestHybridTUNLogLevelFollowsTheSettings(t *testing.T) {
	level := func() string {
		cfg := buildHybridTUNConfig("vair-test", "203.0.113.139", 10819, 10818, false)
		log, _ := cfg["log"].(map[string]interface{})
		lvl, _ := log["level"].(string)
		return lvl
	}
	for _, tc := range []struct {
		name              string
		verbose, ruleStat bool
		want              string
	}{
		{"quiet by default", false, false, "warn"},
		{"verbose logs", true, false, "info"},
		{"rule statistics", false, true, "debug"},
		{"both", true, true, "debug"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withEngineLogSettings(t, tc.verbose, tc.ruleStat)
			if got := level(); got != tc.want {
				t.Errorf("sing-box log level = %q, want %q", got, tc.want)
			}
		})
	}
}

// The whole chain, on the lines sing-box 1.13 really prints in TUN: with only
// "Verbose logs" on — rule statistics off, which is the default — a connection
// the engine opens has to reach the panel and leave it again when the engine
// says it closed. Every link in that chain was broken at once: the level was
// pinned below these lines, the feed was gated on rule statistics, and the TUN
// paths read their engine's stderr without offering it to anyone.
func TestTUNConnectionsReachThePanelOnVerboseLogsAlone(t *testing.T) {
	withEngineLogSettings(t, true, false)
	recordConnections(t)
	conns.Lock()
	conns.m = map[int64]*connEntry{}
	conns.Unlock()
	tunConns.Lock()
	tunConns.m = map[string]*connEntry{}
	tunConns.Unlock()
	ClearConnectionTotals()
	t.Cleanup(ClearConnectionTotals)

	const id = "1503289894"
	open := "+0700 2026-08-15 19:38:01 INFO [" + id + " 0ms] inbound/tun[tun-in]: inbound connection to example.com:443"
	offerToCounters("singbox", []byte(open))

	rows := LiveConnections()
	if len(rows) != 1 || rows[0].Dest != "example.com:443" {
		t.Fatalf("rows = %+v, want the connection the engine just opened", rows)
	}

	closed := "+0700 2026-08-15 19:38:04 INFO [" + id + " 12ms] inbound/tun[tun-in]: connection closed"
	offerToCounters("singbox", []byte(closed))
	if rows := LiveConnections(); len(rows) != 0 {
		t.Errorf("rows = %+v, want the closed connection gone from the live table", rows)
	}
	if totals := ConnectionTotals(); len(totals) != 1 || totals[0].Dest != "example.com:443" {
		t.Errorf("totals = %+v, want the finished connection kept for the session", totals)
	}
}

func withEngineLogSettings(t *testing.T, verbose, ruleStats bool) {
	t.Helper()
	settingsMu.Lock()
	prevV, prevR := appSettings.VerboseLogs, appSettings.RuleStats
	appSettings.VerboseLogs, appSettings.RuleStats = verbose, ruleStats
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.VerboseLogs, appSettings.RuleStats = prevV, prevR
		settingsMu.Unlock()
	})
}

// Every line either reader parses has to survive the byte-level rejection that
// keeps a verbose flood from allocating: a phrase dropped here is a feature
// switched off silently.
func TestEngineLinesTheReadersNeedAreNotRejected(t *testing.T) {
	for _, tc := range []struct {
		name, src, line string
		want            bool
	}{
		{"singbox opens a connection", "singbox",
			"inbound/tun[tun-in]: [1234 0ms] inbound connection to example.com:443", true},
		{"singbox names the rule", "singbox",
			"router: match[3] domain_suffix=example.com => route(direct)", true},
		{"singbox closes a connection", "singbox",
			"inbound/tun[tun-in]: [1234 12ms] connection closed", true},
		{"singbox sniffs", "singbox", "router: [1234] sniffed protocol: tls", true},
		{"singbox finds the process", "singbox",
			"router: found process path: /usr/bin/curl, user: ubuntu", true},
		{"singbox chatter", "singbox", "router: updated default interface eth0", false},
		{"xray verdict", "xray", "accepted //example.com:443 [http-in -> direct]", true},
		{"xray chatter", "xray", "[Info] transport/internet/tcp: dialing TCP", false},
		{"another source", "other", "accepted //example.com:443", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := engineLineOfInterest(tc.src, []byte(tc.line)); got != tc.want {
				t.Errorf("engineLineOfInterest(%q) = %v, want %v", tc.line, got, tc.want)
			}
		})
	}

	// The colour sing-box wraps the connection id in must not hide the phrase.
	coloured := "inbound/tun[tun-in]: [\x1b[38;5;148m3400311066\x1b[0m 0ms] inbound connection to example.com:443"
	if !engineLineOfInterest("singbox", []byte(coloured)) {
		t.Error("a coloured sing-box line was rejected")
	}
}
