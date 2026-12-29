package core

import (
	"io"
	"strings"
	"testing"

	"vair/internal/tunclient"
)

// "Count rule matches" runs sing-box at debug because the rule-match line is
// printed at no lower level. That is a request for a counter, not for a wall of
// narration — and the narration used to arrive anyway, with "Verbose logs"
// switched off and looking broken.
func TestDebugNarrationNeedsVerboseLogs(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	dbg := []byte("+0700 2026-08-16 14:02:32 DEBUG [414 2ms] router: match[3] process_name=[xray.exe] => route(direct)")
	info := []byte("+0700 2026-08-16 14:02:32 INFO [414 0ms] inbound/tun[tun-in]: inbound connection to 198.18.0.32:443")
	err := []byte("+0700 2026-08-16 14:02:32 ERROR something broke")

	settingsMu.Lock()
	appSettings.VerboseLogs = false
	settingsMu.Unlock()
	colored := []byte("+0700 2026-08-16 14:02:32 \x1b[37mDEBUG\x1b[0m [\x1b[38;5;87m414\x1b[0m 2ms] router: match[3] process_name=[xray.exe] => route(direct)")
	for _, drop := range [][]byte{dbg, colored} {
		if engineLineWanted("singbox", drop) {
			t.Errorf("a debug line reaches the panel with verbose logs off: %s", drop)
		}
	}
	tunclient.HelperLine("singbox", "info", string(colored)+" kept")
	for _, l := range logs.Snapshot() {
		if strings.HasSuffix(l.Msg, " kept") {
			t.Error("a debug line of the service's engine reaches the panel with verbose logs off")
		}
	}
	for _, keep := range [][]byte{info, err} {
		if !engineLineWanted("singbox", keep) {
			t.Errorf("dropped a line that is not debug: %s", keep)
		}
	}
	// xray has no debug level and its access lines must survive whatever the
	// word "DEBUG" happens to appear inside.
	if !engineLineWanted("xray", dbg) {
		t.Error("xray output is being filtered by sing-box's level word")
	}

	settingsMu.Lock()
	appSettings.VerboseLogs = true
	settingsMu.Unlock()
	if !engineLineWanted("singbox", dbg) {
		t.Error("verbose logs is on and the debug line is still dropped")
	}
}

// sing-box's HTTP inbound prints an ERROR when a program connects to the local
// HTTP proxy and leaves without a request — Vair's own port check on every
// start, and a browser closing a connection it never used. Users read it as a
// fault in a working connection, so the line is not kept. A request that does
// fail must still be.
func TestEmptyHTTPConnectionIsNotLogged(t *testing.T) {
	drop := []string{
		// The port check right after connecting, and an idle browser
		// connection closed after a minute.
		"+0000 2026-01-01 12:40:39 ERROR [650365911 39ms] inbound/http[http-in]: process connection from 127.0.0.1:57576: read http request: EOF",
		"+0000 2026-01-01 12:47:17 ERROR [2743139759 1m3s] inbound/http[http-in]: process connection from 127.0.0.1:57718: read http request: EOF\r",
		// The same with sing-box's colours on.
		"+0000 2026-01-01 12:35:47 \x1b[31mERROR\x1b[0m [\x1b[38;5;87m3579582791\x1b[0m 26ms] inbound/http[http-in]: process connection from 127.0.0.1:54529: read http request: EOF",
	}
	keep := []string{
		// A request that failed.
		"+0000 2026-01-01 12:41:00 ERROR [530226974 4ms] inbound/http[http-in]: process connection from 127.0.0.1:54535: (open connection to 203.0.113.10:443 using outbound/direct[direct]: dial tcp 203.0.113.10:443: i/o timeout)",
		// Another inbound, and the words somewhere other than the end.
		"+0000 2026-01-01 12:41:00 ERROR [1 0ms] inbound/socks[socks-in]: process connection from 127.0.0.1:1: read http request: EOF",
		"+0000 2026-01-01 12:41:00 ERROR [1 0ms] inbound/http[http-in]: process connection from 127.0.0.1:1: read http request: EOF; then more",
	}
	for _, l := range drop {
		if engineLineWanted("singbox", []byte(l)) {
			t.Errorf("kept: %q", l)
		}
	}
	for _, l := range keep {
		if !engineLineWanted("singbox", []byte(l)) {
			t.Errorf("dropped: %q", l)
		}
	}
	// Only sing-box prints it; xray's output is not filtered by its words.
	if !engineLineWanted("xray", []byte(drop[0])) {
		t.Error("an xray line was dropped by sing-box's wording")
	}

	// Test engines traced into the panel go through lineSink, not
	// engineLineWanted.
	label := "empty-http-conn-test"
	w := &lineSink{engine: "singbox", name: label}
	io.WriteString(w, drop[0]+"\n"+keep[0]+"\n") //nolint:errcheck
	var got []string
	for _, ln := range logs.Snapshot() {
		if strings.Contains(ln.Msg, "["+label+"]") {
			got = append(got, ln.Msg)
		}
	}
	if len(got) != 1 || !strings.Contains(got[0], "i/o timeout") {
		t.Errorf("lineSink kept %q, want only the failed request", got)
	}
}
