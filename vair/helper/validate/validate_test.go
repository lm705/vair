package validate

import (
	"strings"
	"testing"
)

// The real allowed directories, used verbatim: these are Linux paths whatever
// machine the test runs on, which is the point of the validator using slash
// semantics rather than the host's.
var opt = Options{AllowedPathPrefixes: []string{"/usr/lib/vair/rulesets", "/run/vair/rulesets"}}

// good is the shape the app actually generates for TUN mode, trimmed to what
// matters here: a tun inbound, the LAN proxy inbound, and a rule_set path.
const good = `{
  "log": {"level": "warn", "timestamp": true},
  "dns": {"servers": [{"type": "tls", "tag": "dns-remote", "server": "1.1.1.1"}]},
  "inbounds": [
    {"type": "tun", "tag": "tun-in", "interface_name": "vair0", "auto_route": true, "stack": "mixed"},
    {"type": "mixed", "tag": "lan-in", "listen": "0.0.0.0", "listen_port": 10819}
  ],
  "outbounds": [{"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 10818}],
  "route": {
    "rules": [{"rule_set": "geosite-ru", "outbound": "direct"}],
    "rule_set": [{"type": "local", "tag": "geosite-ru", "format": "binary",
                  "path": "/usr/lib/vair/rulesets/geosite-ru.srs"}]
  }
}`

func TestAcceptsWhatTheAppGenerates(t *testing.T) {
	if _, err := Config([]byte(good), opt); err != nil {
		t.Fatalf("a config of the shape we generate must pass: %v", err)
	}
}

// The escalations this package exists to stop.
func TestRejectsEscalations(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
		want string
	}{
		{
			// An arbitrary file write as root, in the most innocuous-looking block.
			"log.output",
			`{"log":{"output":"/etc/cron.d/pwn"},"inbounds":[{"type":"tun","interface_name":"vair0"}]}`,
			`log: "output"`,
		},
		{
			// That API is an HTTP control surface; as root it is a shell.
			"experimental block",
			`{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"}},"inbounds":[{"type":"tun","interface_name":"vair0"}]}`,
			"experimental",
		},
		{
			"reading a file outside the sandbox",
			`{"inbounds":[{"type":"tun","interface_name":"vair0"}],
			  "route":{"rule_set":[{"type":"local","path":"/etc/shadow"}]}}`,
			"outside the allowed directories",
		},
		{
			// ../ out of an allowed prefix must not survive cleaning.
			"escaping with dot-dot",
			`{"inbounds":[{"type":"tun","interface_name":"vair0"}],
			  "route":{"rule_set":[{"type":"local","path":"/usr/lib/vair/rulesets/../../../etc/shadow"}]}}`,
			"outside the allowed directories",
		},
		{
			// A prefix match on the STRING rather than the path boundary would
			// let /run/vair/rulesets-evil pass for an allowed /run/vair/rulesets.
			"sibling directory with a shared prefix",
			`{"inbounds":[{"type":"tun","interface_name":"vair0"}],
			  "route":{"rule_set":[{"type":"local","path":"/run/vair/rulesets-evil/rules.srs"}]}}`,
			"outside the allowed directories",
		},
		{
			// The helper's own directory holds the running configuration and the
			// engine's pid; only its rule-sets are a config's to name.
			"the helper's own files",
			`{"inbounds":[{"type":"tun","interface_name":"vair0"}],
			  "route":{"rule_set":[{"type":"local","path":"/run/vair/tun.json"}]}}`,
			"outside the allowed directories",
		},
		{
			// The user's own data dir is writable BY the user, which is exactly
			// the caller we do not trust — it must not be reachable.
			"the user's home",
			`{"inbounds":[{"type":"tun","interface_name":"vair0"}],
			  "route":{"rule_set":[{"type":"local","path":"/home/user/.local/share/vair/rulesets/x.srs"}]}}`,
			"outside the allowed directories",
		},
		{
			"binding a privileged port",
			`{"inbounds":[{"type":"tun","interface_name":"vair0"},{"type":"mixed","listen_port":80}]}`,
			"privileged port",
		},
		{
			// Reconfiguring an interface that is not ours.
			"someone else's interface",
			`{"inbounds":[{"type":"tun","interface_name":"eth0"}]}`,
			"not one of ours",
		},
		{
			"no tun inbound at all",
			`{"inbounds":[{"type":"mixed","listen_port":10819}]}`,
			"exactly one tun inbound",
		},
		{
			"two tun inbounds",
			`{"inbounds":[{"type":"tun","interface_name":"vair0"},{"type":"tun","interface_name":"vair1"}]}`,
			"exactly one tun inbound",
		},
		{
			"an inbound type we do not support",
			`{"inbounds":[{"type":"tun","interface_name":"vair0"},{"type":"shadowsocks","listen_port":8388}]}`,
			"unsupported type",
		},
		{
			"a relative path",
			`{"inbounds":[{"type":"tun","interface_name":"vair0"}],
			  "route":{"rule_set":[{"type":"local","path":"rules.srs"}]}}`,
			"must be an absolute path",
		},
		{
			"not JSON at all",
			`this is not a config`,
			"not a JSON object",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Config([]byte(tc.cfg), opt)
			if err == nil {
				t.Fatalf("accepted a config that should have been refused")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

// A path nested somewhere this package does not specifically know about must
// still be checked — the walk covers the whole document on purpose, so a new
// sing-box field cannot quietly become an unchecked file reference.
func TestPathsAreCheckedAnywhereInTheDocument(t *testing.T) {
	cfg := `{"inbounds":[{"type":"tun","interface_name":"vair0"}],
	         "dns":{"servers":[{"type":"udp","tag":"x","some_new_path":"/etc/shadow"}]}}`
	_, err := Config([]byte(cfg), opt)
	if err == nil || !strings.Contains(err.Error(), "outside the allowed directories") {
		t.Fatalf("a *_path field anywhere must be checked, got %v", err)
	}
}

// Strings that merely look like paths are not files and must not be rejected —
// a domain rule or a URL would otherwise fail validation.
func TestNonPathStringsAreLeftAlone(t *testing.T) {
	cfg := `{"inbounds":[{"type":"tun","interface_name":"vair0"}],
	         "outbounds":[{"type":"socks","server":"127.0.0.1","server_port":10818}],
	         "route":{"rules":[{"domain_suffix":["/etc/passwd",".example.com"],"outbound":"direct"}]}}`
	if _, err := Config([]byte(cfg), opt); err != nil {
		t.Fatalf("a non-path string must not be treated as a file: %v", err)
	}
}

// Interface names we do and do not accept.
func TestInterfaceNames(t *testing.T) {
	for _, name := range []string{"vair", "vair0", "vair12"} {
		cfg := `{"inbounds":[{"type":"tun","interface_name":"` + name + `"}]}`
		if _, err := Config([]byte(cfg), opt); err != nil {
			t.Errorf("%q should be accepted: %v", name, err)
		}
	}
	for _, name := range []string{"", "vair123", "vair0; rm -rf /", "wg0", "vairX"} {
		cfg := `{"inbounds":[{"type":"tun","interface_name":"` + name + `"}]}`
		if _, err := Config([]byte(cfg), opt); err == nil {
			t.Errorf("%q should be refused", name)
		}
	}
}

// With no allowed prefixes configured, no path is acceptable — the zero value
// of Options must be the closed one.
func TestZeroOptionsAllowNoPaths(t *testing.T) {
	cfg := `{"inbounds":[{"type":"tun","interface_name":"vair0"}],
	        "route":{"rule_set":[{"type":"local","path":"/usr/lib/vair/rulesets/x.srs"}]}}`
	if _, err := Config([]byte(cfg), Options{}); err == nil {
		t.Fatal("the zero Options must refuse every path")
	}
}

// A DoH server's URL path is not a file, and rejecting it rejected the app's own
// configuration — found by validating what the generator actually produces.
func TestDoHURLPathIsNotAFilePath(t *testing.T) {
	cfg := `{"inbounds":[{"type":"tun","interface_name":"vair0"}],
	         "dns":{"servers":[{"type":"https","server":"1.1.1.1","path":"/dns-query","tag":"dns-remote"}]}}`
	if _, err := Config([]byte(cfg), opt); err != nil {
		t.Fatalf("a DoH path must not be treated as a file: %v", err)
	}
}

// The same key inside route.rule_set IS a file and stays checked.
func TestRuleSetPathIsStillAFilePath(t *testing.T) {
	cfg := `{"inbounds":[{"type":"tun","interface_name":"vair0"}],
	         "route":{"rule_set":[{"type":"local","path":"/etc/shadow"}]}}`
	if _, err := Config([]byte(cfg), opt); err == nil {
		t.Fatal("a rule_set path outside the allowed directories must be refused")
	}
}

// WireGuard arrives as a top-level endpoints entry, so the helper has to accept
// that key — and only for the one type it was opened for.
func TestEndpointsAreAcceptedForWireGuardOnly(t *testing.T) {
	wg := `{"inbounds":[{"type":"tun","interface_name":"vair0"}],
	        "endpoints":[{"type":"wireguard","tag":"proxy","address":["172.16.0.2/32"],
	                      "private_key":"aFq3ZBhTDbMwEQOgKdN0N6dxpjBFVCVKMwJVJvHhVGM=",
	                      "peers":[{"address":"h","port":2408,"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}]}]}`
	if _, err := Config([]byte(wg), opt); err != nil {
		t.Fatalf("a WireGuard endpoint must be accepted: %v", err)
	}

	// Tailscale authenticates, keeps state on disk and can expose an SSH server.
	// A caller in the socket's group must not be able to ask a root service for
	// any of that.
	ts := `{"inbounds":[{"type":"tun","interface_name":"vair0"}],
	        "endpoints":[{"type":"tailscale","tag":"proxy","state_directory":"/etc"}]}`
	_, err := Config([]byte(ts), opt)
	if err == nil {
		t.Fatal("an endpoint type we never opened this door for was accepted")
	}
	if !strings.Contains(err.Error(), "unsupported type") {
		t.Errorf("error %q does not name the type", err)
	}
}

// "Apps without VPN" reaches the helper as a route rule of regexes over process
// paths. It has to pass: the paths in it are the user's own programs, which live
// nowhere near the directories this validator allows files in — and it does pass
// only because the key is process_path_regex, not process_path. A rename
// upstream, or a change of mind here, would silently break split tunnelling on
// Linux, which is why this is a test and not a comment.
func TestAcceptsProcessRegexRules(t *testing.T) {
	cfg := strings.Replace(good,
		`"rules": [{"rule_set": "geosite-ru", "outbound": "direct"}],`,
		`"rules": [{"process_path_regex": ["(?i)[/\\]firefox(\\.exe)?$", "(?i)^/usr/bin/curl$"], "outbound": "direct"},
                   {"rule_set": "geosite-ru", "outbound": "direct"}],`, 1)
	if cfg == good {
		t.Fatal("the fixture changed shape; this test edits it by hand")
	}
	if _, err := Config([]byte(cfg), opt); err != nil {
		t.Fatalf("an apps-without-VPN rule must pass the helper: %v", err)
	}
}

// The same rule written with sing-box's plain process_path must NOT pass: the
// validator reads any *_path as a file it has to vouch for, and a user's program
// is outside the directories it can vouch for. Recorded so the generator is
// never "simplified" into that key.
func TestRejectsPlainProcessPath(t *testing.T) {
	cfg := strings.Replace(good,
		`"rules": [{"rule_set": "geosite-ru", "outbound": "direct"}],`,
		`"rules": [{"process_path": ["/usr/bin/firefox"], "outbound": "direct"}],`, 1)
	_, err := Config([]byte(cfg), opt)
	if err == nil {
		t.Fatal("process_path naming a program outside the allowed directories was accepted")
	}
	if !strings.Contains(err.Error(), "outside the allowed directories") {
		t.Fatalf("rejected for the wrong reason: %v", err)
	}
}
