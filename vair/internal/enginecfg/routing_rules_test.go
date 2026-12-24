package enginecfg

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestClassifyRules(t *testing.T) {
	b := classifyRules([]string{
		"youtube.com",            // plain domain
		"1.2.3.4",                // IP
		"10.0.0.0/8",             // CIDR
		"full:exact.example.com", // exact
		"regexp:.*\\.ads\\.net",  // regex
		"domain:vk.com",          // explicit suffix
		"geosite:category-ads",   // xray-only category
		"geoip:cn",               // xray-only category
		"  ",                     // blank, dropped
	})

	wantXD := []string{"domain:youtube.com", "full:exact.example.com", "regexp:.*\\.ads\\.net", "domain:vk.com", "geosite:category-ads"}
	if !reflect.DeepEqual(b.xDomains, wantXD) {
		t.Fatalf("xDomains = %v, want %v", b.xDomains, wantXD)
	}
	wantXI := []string{"1.2.3.4", "10.0.0.0/8", "geoip:cn"}
	if !reflect.DeepEqual(b.xIPs, wantXI) {
		t.Fatalf("xIPs = %v, want %v", b.xIPs, wantXI)
	}
	// sing-box: categories dropped; the rest split by matcher type.
	if !reflect.DeepEqual(b.sSuffix, []string{"youtube.com", "vk.com"}) {
		t.Fatalf("sSuffix = %v", b.sSuffix)
	}
	if !reflect.DeepEqual(b.sExact, []string{"exact.example.com"}) {
		t.Fatalf("sExact = %v", b.sExact)
	}
	if !reflect.DeepEqual(b.sRegex, []string{".*\\.ads\\.net"}) {
		t.Fatalf("sRegex = %v", b.sRegex)
	}
	if !reflect.DeepEqual(b.sIPs, []string{"1.2.3.4", "10.0.0.0/8"}) {
		t.Fatalf("sIPs = %v", b.sIPs)
	}
}

// The apps list is matched against a process's full path, and the patterns it
// generates are the whole reason "Apps without VPN" works at all: sing-box
// compares process names byte for byte, and no Windows program is spelled the
// way the picker lists it. Each case here is a real path the engine reported.
func TestProcessMatchRegex(t *testing.T) {
	for _, tc := range []struct {
		entry   string
		match   []string
		nomatch []string
	}{
		{
			entry:   "discord.exe",
			match:   []string{`C:\Users\win\AppData\Local\Discord\Discord.exe`, `C:\x\discord.exe`},
			nomatch: []string{`C:\x\notdiscord.exe`, `C:\discord.exe.bak`, `C:\discord\other.exe`},
		},
		{
			// No extension: the field has always offered "firefox", and on Windows
			// the process is firefox.exe.
			entry:   "firefox",
			match:   []string{`C:\Program Files\Mozilla Firefox\firefox.exe`, "/usr/lib/firefox/firefox"},
			nomatch: []string{"/usr/bin/firefox-bin", `C:\x\firefoxx.exe`},
		},
		{
			// A full path is how two programs with one name are told apart.
			entry:   `C:\Program Files\Git\bin\git.exe`,
			match:   []string{`C:\Program Files\Git\bin\git.exe`, `c:\program files\git\bin\GIT.EXE`},
			nomatch: []string{`C:\Users\win\scoop\git.exe`},
		},
		{
			entry:   "/usr/bin/curl",
			match:   []string{"/usr/bin/curl"},
			nomatch: []string{"/opt/usr/bin/curl", "/usr/bin/curling"},
		},
		{
			// A partial path has to start where a path component starts.
			entry:   `bin\curl.exe`,
			match:   []string{`C:\msys64\bin\curl.exe`},
			nomatch: []string{`C:\msys64\sbin\curl.exe`},
		},
	} {
		pat := ProcessMatchRegex(tc.entry)
		re, err := regexp.Compile(pat)
		if err != nil {
			t.Errorf("%q produced %q, which does not compile: %v", tc.entry, pat, err)
			continue
		}
		for _, p := range tc.match {
			if !re.MatchString(p) {
				t.Errorf("%q → %q did not match %q", tc.entry, pat, p)
			}
		}
		for _, p := range tc.nomatch {
			if re.MatchString(p) {
				t.Errorf("%q → %q wrongly matched %q", tc.entry, pat, p)
			}
		}
	}
	if got := ProcessMatchRegex("   "); got != "" {
		t.Errorf("a blank line produced %q, want no rule at all", got)
	}
}

func TestRuleEmission(t *testing.T) {
	b := classifyRules([]string{"a.com", "1.2.3.4"})

	// xray: one domain rule + one ip rule, tagged.
	xr := xrayRules(b, "proxy")
	if len(xr) != 2 {
		t.Fatalf("xray rules = %d, want 2", len(xr))
	}
	if xr[0].(map[string]interface{})["outboundTag"] != "proxy" ||
		xr[1].(map[string]interface{})["outboundTag"] != "proxy" {
		t.Fatalf("xray tag wrong: %v", xr)
	}

	// sing-box direct: suffix + ip_cidr rules with "outbound".
	sd := singboxListRules(b, "direct", false)
	if len(sd) != 2 {
		t.Fatalf("sing-box direct rules = %d, want 2", len(sd))
	}
	for _, r := range sd {
		m := r.(map[string]interface{})
		if m["outbound"] != "direct" {
			t.Fatalf("sing-box outbound wrong: %v", m)
		}
		if _, isBlock := m["action"]; isBlock {
			t.Fatalf("non-block rule must not set action: %v", m)
		}
	}

	// sing-box block: action reject, no outbound.
	sb := singboxListRules(b, "", true)
	for _, r := range sb {
		m := r.(map[string]interface{})
		if m["action"] != "reject" {
			t.Fatalf("block rule must reject: %v", m)
		}
		if _, hasOut := m["outbound"]; hasOut {
			t.Fatalf("block rule must not set outbound: %v", m)
		}
	}

	if classifyRules(nil).empty() != true {
		t.Fatal("empty entries must yield empty buckets")
	}
}

func TestRuleConditionsInBothEngines(t *testing.T) {
	b := classifyRules([]string{"port:80,443", "port:1000-2000", "udp:443", "network:udp", "protocol:bittorrent", "protocol:stun", "example.com"})
	xr := e26ToJSON(xrayRules(b, "block"))
	for _, want := range []string{
		`{"outboundTag":"block","port":"80,443,1000-2000","type":"field"}`,
		`{"network":"udp","outboundTag":"block","port":"443","type":"field"}`,
		`{"network":"udp","outboundTag":"block","type":"field"}`,
		`{"outboundTag":"block","protocol":["bittorrent"],"type":"field"}`,
		`"domain":["domain:example.com"]`,
	} {
		if !strings.Contains(xr, want) {
			t.Errorf("xray rules lack %s: %s", want, xr)
		}
	}
	sb := e26ToJSON(singboxListRules(b, "", true))
	for _, want := range []string{
		`{"action":"reject","port":[80,443],"port_range":["1000:2000"]}`,
		`{"action":"reject","network":["udp"],"port":[443]}`,
		`{"action":"reject","network":["udp"]}`,
		`{"action":"reject","protocol":["bittorrent","stun"]}`,
		`"domain_suffix":["example.com"]`,
	} {
		if !strings.Contains(sb, want) {
			t.Errorf("sing-box rules lack %s: %s", want, sb)
		}
	}
	// A DNS query has a name, not a port: only the site goes into DNS rules.
	if d := e26ToJSON(dnsListRules([]string{"port:443", "protocol:quic", "example.com"}, "dns-direct")); d != `[{"domain_suffix":["example.com"],"server":"dns-direct"}]` {
		t.Errorf("DNS rules: %s", d)
	}
}

// A broken expression is left out of both configurations instead of making
// sing-box refuse to start, and the lines around it still apply.
func TestABrokenRuleIsLeftOut(t *testing.T) {
	b := classifyRules([]string{"regexp:(unclosed", "*.ok.example", "regexp:^fine\\.example$"})
	if len(b.sRegex) != 1 || b.sRegex[0] != "^fine\\.example$" {
		t.Errorf("sing-box expressions = %v, want only the valid one", b.sRegex)
	}
	if len(b.sSuffix) != 1 || b.sSuffix[0] != "ok.example" {
		t.Errorf("sing-box suffixes = %v, want ok.example", b.sSuffix)
	}
	for _, x := range b.xDomains {
		if strings.Contains(x, "unclosed") {
			t.Errorf("xray got the broken expression: %v", b.xDomains)
		}
	}
}

// What people paste is read as what they meant, and what cannot be a rule is
// said to be one rather than going in and never matching — or, for a broken
// expression, stopping sing-box from starting at all.
func TestARuleIsReadAsMeant(t *testing.T) {
	for _, tc := range []struct{ in, want, err string }{
		{"example.com", "example.com", ""},
		{"*.Example.COM", "example.com", ""},
		{".example.com", "example.com", ""},
		{"https://www.example.org/path?q=1#x", "www.example.org", ""},
		{"example.com:8443", "example.com", ""},
		{"user@example.net", "example.net", ""},
		{"президент.рф", "xn--d1abbgf6aiiy.xn--p1ai", ""},
		{"full:*.a.example", "full:a.example", ""},
		{"domain:https://b.example/", "domain:b.example", ""},
		{"regexp:^api\\.Example\\.org$", "regexp:^api\\.Example\\.org$", ""}, // case kept: \D is not \d
		{"10.0.0.0/8", "10.0.0.0/8", ""},
		{"http://1.2.3.4/", "1.2.3.4", ""},
		{"2001:db8::1", "2001:db8::1", ""},
		{"geoip:CN", "geoip:cn", ""},
		{"regexp:(unclosed", "", "regexp"},
		{"regexp:", "", "regexp"},
		{"exa mple.com", "", "host"},
		{"example..com", "", "host"},
		{"https://", "", "host"},
	} {
		got := CheckRules("", []string{tc.in})
		if len(got) != 1 {
			t.Fatalf("%q: %d answers", tc.in, len(got))
		}
		if got[0].Value != tc.want || got[0].Error != tc.err {
			t.Errorf("%q → value %q error %q, want %q %q", tc.in, got[0].Value, got[0].Error, tc.want, tc.err)
		}
	}
	if d := CheckRules("", []string{"regexp:(unclosed"})[0].Detail; !strings.Contains(d, "missing closing )") {
		t.Errorf("the engine's own words are not passed on: %q", d)
	}
}

// RFC 3492's own examples, and the label the country zone is written in.
func TestPunycode(t *testing.T) {
	for in, want := range map[string]string{
		"рф":        "p1ai",
		"президент": "d1abbgf6aiiy",
		"bücher":    "bcher-kva",
		"пример":    "e1afmkfd",
	} {
		if got, err := punycode(in); err != nil || got != want {
			t.Errorf("punycode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
