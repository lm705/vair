package core

import (
	"testing"
)

// withRuleLists installs rule lists for one test and restores what was there.
func withRuleLists(t *testing.T, block, direct, proxy, apps []string) {
	t.Helper()
	settingsMu.Lock()
	old := appSettings
	appSettings.BlockDomains, appSettings.DirectDomains = block, direct
	appSettings.ProxyDomains, appSettings.DirectApps = proxy, apps
	appSettings.RuleStats = true
	settingsMu.Unlock()

	ruleStats.mu.Lock()
	ruleStats.hits = map[string]map[string]*ruleHit{}
	ruleStats.inEffect = map[string]map[string]bool{}
	ruleStats.observed = 0
	ruleStats.mu.Unlock()

	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = old
		settingsMu.Unlock()
	})
}

func hitsFor(list, entry string) int {
	ruleStats.mu.Lock()
	defer ruleStats.mu.Unlock()
	if h := ruleStats.hits[list][entry]; h != nil {
		return h.Hits
	}
	return 0
}

// The lines are copied from a real sing-box run, one per matcher shape our
// generator emits. A format change upstream shows up here rather than as
// counters that quietly stay at zero.
func TestSingboxMatchLinesAreCredited(t *testing.T) {
	withRuleLists(t,
		[]string{"full:ads.example.org"},
		[]string{"example.com", "regexp:^never.*\\.com$", "1.1.1.0/24"},
		[]string{"work.example.net"},
		[]string{"chrome.exe"},
	)
	for _, line := range []string{
		`+0700 2026-08-07 10:39:07 DEBUG [1551945191 1ms] router: match[1] domain_suffix=example.com => route(direct)`,
		`+0700 2026-08-07 10:39:07 DEBUG [524119620 0ms] router: match[0] domain=ads.example.org => reject`,
		`+0700 2026-08-07 10:39:07 DEBUG [1231793423 1ms] router: match[2] domain_regex=^never.*\.com$ => route(direct)`,
		`+0700 2026-08-07 10:39:12 DEBUG [1323019540 0ms] router: match[3] ip_cidr=1.1.1.0/24 => route(direct)`,
		`+0700 2026-08-07 10:39:13 DEBUG [2112660046 0ms] router: match[5] domain_suffix=work.example.net => route(proxy)`,
		`+0700 2026-08-07 10:39:14 DEBUG [2112660047 0ms] router: match[6] process_path_regex=(?i)[/\\]chrome\.exe$ => route(direct)`,
	} {
		noteEngineLine("singbox", line)
	}
	for _, tc := range []struct{ list, entry string }{
		{ruleListDirect, "example.com"},
		{ruleListBlock, "full:ads.example.org"},
		{ruleListDirect, `regexp:^never.*\.com$`},
		{ruleListDirect, "1.1.1.0/24"},
		{ruleListProxy, "work.example.net"},
		{ruleListApps, "chrome.exe"},
	} {
		if n := hitsFor(tc.list, tc.entry); n != 1 {
			t.Errorf("%s/%q got %d hits, want 1", tc.list, tc.entry, n)
		}
	}
	if ruleStats.observed != 6 {
		t.Errorf("observed = %d, want 6", ruleStats.observed)
	}
}

// A rule of ours rather than the user's — the mode's own carve-outs match on
// the same matcher types, and crediting them to a user line would invent hits.
func TestOurOwnRulesAreNotCreditedToAnyone(t *testing.T) {
	withRuleLists(t, nil, []string{"example.com"}, nil, nil)
	noteEngineLine("singbox",
		`DEBUG [1] router: match[9] domain_suffix=ip-api.com => route(proxy)`)
	if n := hitsFor(ruleListDirect, "example.com"); n != 0 {
		t.Errorf("credited an unrelated match to a user rule (%d hits)", n)
	}
	if ruleStats.observed != 1 {
		t.Errorf("observed = %d — the match still happened, it just wasn't ours", ruleStats.observed)
	}
}

// xray names the destination and the outbound but not the rule, so the line is
// found by matching the host the same way the generator classified it.
func TestXrayAccessLinesAreCredited(t *testing.T) {
	withRuleLists(t, nil,
		[]string{"example.com", "10.8.0.0/16"},
		[]string{"full:exact.example.net"}, nil)
	// Every spelling a real xray produced: a CONNECT, a plain HTTP request, a
	// network-prefixed destination, and the second arrow shape.
	for _, line := range []string{
		`2026/08/07 10:39:07 from 127.0.0.1:5100 accepted //sub.example.com:443 [http-in -> direct]`,
		`2026/08/07 10:39:08 from 127.0.0.1:5101 accepted tcp:exact.example.net:443 [http-in -> proxy]`,
		`2026/08/07 10:39:09 from 127.0.0.1:5102 accepted http://10.8.0.5/x?y=1 [socks-in >> direct]`,
	} {
		noteEngineLine("xray", line)
	}
	for _, tc := range []struct{ list, entry string }{
		{ruleListDirect, "example.com"},
		{ruleListProxy, "full:exact.example.net"},
		{ruleListDirect, "10.8.0.0/16"},
	} {
		if n := hitsFor(tc.list, tc.entry); n != 1 {
			t.Errorf("%s/%q got %d hits, want 1", tc.list, tc.entry, n)
		}
	}
}

// A suffix rule covers the domain itself and its subdomains, and nothing that
// merely ends in the same letters.
func TestSuffixMatchingIsNotSubstringMatching(t *testing.T) {
	withRuleLists(t, nil, []string{"example.com"}, nil, nil)
	noteEngineLine("xray", `accepted //notexample.com:443 [http-in -> direct]`)
	if n := hitsFor(ruleListDirect, "example.com"); n != 0 {
		t.Errorf("notexample.com was credited to example.com (%d hits)", n)
	}
	noteEngineLine("xray", `accepted //example.com:443 [http-in -> direct]`)
	if n := hitsFor(ruleListDirect, "example.com"); n != 1 {
		t.Errorf("the domain itself was not credited (%d hits)", n)
	}
}

// The distinction the whole feature rests on: a rule that has never fired reads
// differently from a rule the running engine has never been given.
func TestPendingIsNotTheSameAsNeverMatched(t *testing.T) {
	withRuleLists(t, nil, []string{"loaded.example.com", "just-typed.example.com"}, nil, nil)
	armRuleStats(nil, []string{"loaded.example.com"}, nil, nil)

	lists := RuleStats().Lists[ruleListDirect]
	if d := lists["loaded.example.com"]; d.Pending || d.Hits != 0 {
		t.Errorf("loaded rule: pending=%v hits=%d, want a live rule with no hits yet", d.Pending, d.Hits)
	}
	if d := lists["just-typed.example.com"]; !d.Pending {
		t.Error("a rule added after the connection started is reported as if the engine had it")
	}
}

// geosite:/geoip: are matched inside the engine's own database; a hit on one
// carries nothing we could tie back to the line, and claiming "never matched"
// about it would be a lie.
func TestCategoryEntriesAreMarkedUntracked(t *testing.T) {
	withRuleLists(t, nil, []string{"geosite:google", "example.com"}, nil, nil)
	lists := RuleStats().Lists[ruleListDirect]
	if lists["geosite:google"].Tracked {
		t.Error("a geosite: category claims to be tracked")
	}
	if !lists["example.com"].Tracked {
		t.Error("a plain domain claims to be untracked")
	}
}

// Counting is off by default, and off means off: no parsing, no counters.
func TestNothingIsCountedWhileTheFeatureIsOff(t *testing.T) {
	withRuleLists(t, nil, []string{"example.com"}, nil, nil)
	settingsMu.Lock()
	appSettings.RuleStats = false
	settingsMu.Unlock()
	noteEngineLine("singbox", `DEBUG router: match[1] domain_suffix=example.com => route(direct)`)
	if n := hitsFor(ruleListDirect, "example.com"); n != 0 {
		t.Errorf("counted %d hits with the feature off", n)
	}
}

// The destination token is written four ways, and a parser that only knows one
// of them counts a quarter of the traffic.
func TestXrayDestinationSpellings(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"http://example.com/", "example.com"},
		{"http://example.com/path?q=1", "example.com"},
		{"//example.com:443", "example.com"},
		{"tcp:example.com:443", "example.com"},
		{"udp:1.1.1.1:53", "1.1.1.1"},
		{"[2606:4700::1111]:443", "2606:4700::1111"},
	} {
		if got := xrayDestHost(tc.in); got != tc.want {
			t.Errorf("xrayDestHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The shape that broke the first version: a rule built from more than one line
// prints its whole value set and not the member that matched, so the credit has
// to come from where the connection was going.
func TestSingboxValueSetIsResolvedByDestination(t *testing.T) {
	withRuleLists(t, nil, []string{"example.com", "never-visited.invalid"}, nil, nil)
	for _, line := range []string{
		`+0700 2026-08-07 10:54:10 INFO [3400311066 0ms] inbound/http[http-in]: inbound connection to example.com:80`,
		`+0700 2026-08-07 10:54:10 DEBUG [3400311066 2ms] router: sniffed protocol: http, domain: example.com`,
		`+0700 2026-08-07 10:54:10 DEBUG [3400311066 2ms] router: match[4] domain_suffix=[example.com never-visited.invalid] => route(direct)`,
	} {
		noteEngineLine("singbox", line)
	}
	if n := hitsFor(ruleListDirect, "example.com"); n != 1 {
		t.Errorf("example.com got %d hits, want 1", n)
	}
	if n := hitsFor(ruleListDirect, "never-visited.invalid"); n != 0 {
		t.Errorf("the other member of the set was credited too (%d hits)", n)
	}
}

// The same, for a connection with no domain to sniff: TUN carries an address.
func TestSingboxValueSetResolvedByAddress(t *testing.T) {
	withRuleLists(t, nil, []string{"10.8.0.0/16", "192.168.5.0/24"}, nil, nil)
	for _, line := range []string{
		`+0700 2026-08-07 10:54:10 INFO [42 0ms] inbound/tun[tun-in]: inbound connection to 10.8.0.7:22`,
		`+0700 2026-08-07 10:54:10 DEBUG [42 1ms] router: match[4] ip_cidr=[10.8.0.0/16 192.168.5.0/24] => route(direct)`,
	} {
		noteEngineLine("singbox", line)
	}
	if n := hitsFor(ruleListDirect, "10.8.0.0/16"); n != 1 {
		t.Errorf("10.8.0.0/16 got %d hits, want 1", n)
	}
	if n := hitsFor(ruleListDirect, "192.168.5.0/24"); n != 0 {
		t.Errorf("an unrelated range was credited (%d hits)", n)
	}
}

// The lines arrive coloured — sing-box does that into a pipe as well as a
// terminal — and the colour wraps the connection id itself.
func TestColouredLinesAreParsed(t *testing.T) {
	withRuleLists(t, nil, []string{"example.com", "other.example.net"}, nil, nil)
	const e = "\x1b" // the escape byte, spelled out so the source stays printable
	for _, line := range []string{
		"+0700 " + e + "[36mINFO" + e + "[0m [" + e + "[38;5;148m3400311066" + e + "[0m 0ms] inbound/http[http-in]: inbound connection to example.com:80",
		"+0700 " + e + "[37mDEBUG" + e + "[0m [" + e + "[38;5;148m3400311066" + e + "[0m 2ms] router: match[4] domain_suffix=[example.com other.example.net] => route(direct)",
	} {
		noteEngineLine("singbox", line)
	}
	if n := hitsFor(ruleListDirect, "example.com"); n != 1 {
		t.Errorf("example.com got %d hits, want 1 — the colour escapes hid the connection id", n)
	}
}

// An apps list of more than one name prints as a set, exactly like a domain
// list — and the only line that says which program it was is the one the engine
// writes when it looks the process up.
func TestProcessRulesAreCreditedToTheRightApp(t *testing.T) {
	withRuleLists(t, nil, nil, nil, []string{"curl", "wget"})
	for _, line := range []string{
		`+0700 2026-08-07 11:02:19 INFO [1515912719 13ms] router: found process path: /usr/bin/curl, user: ubuntu`,
		`+0700 2026-08-07 11:02:19 DEBUG [1515912719 13ms] router: match[0] process_name=[curl wget] => route(direct)`,
	} {
		noteEngineLine("singbox", line)
	}
	if n := hitsFor(ruleListApps, "curl"); n != 1 {
		t.Errorf("curl got %d hits, want 1", n)
	}
	if n := hitsFor(ruleListApps, "wget"); n != 0 {
		t.Errorf("wget was credited for curl's connection (%d hits)", n)
	}
}

// The same on Windows, where the engine reports a backslash path and the list
// tends to carry the extension.
func TestProcessRulesOnWindowsPaths(t *testing.T) {
	withRuleLists(t, nil, nil, nil, []string{"chrome.exe", "firefox.exe"})
	for _, line := range []string{
		`2026-08-07 11:02:19 INFO [77 1ms] router: found process path: C:\Program Files\Google\Chrome\chrome.exe, user: user`,
		`2026-08-07 11:02:19 DEBUG [77 1ms] router: match[2] process_path_regex=[(?i)[/\\]chrome\.exe$ (?i)[/\\]firefox\.exe$] => route(direct)`,
	} {
		noteEngineLine("singbox", line)
	}
	if n := hitsFor(ruleListApps, "chrome.exe"); n != 1 {
		t.Errorf("chrome.exe got %d hits, want 1", n)
	}
}

// A list written in one case and a program named in another is the case this
// whole matcher exists for: the counter has to agree with the engine, which now
// matches regardless of case.
func TestProcessRulesIgnoreCase(t *testing.T) {
	withRuleLists(t, nil, nil, nil, []string{"discord.exe"})
	for _, line := range []string{
		`2026-08-09 18:35:02 INFO [42 1ms] router: found process path: C:\Users\win\AppData\Local\Discord\Discord.exe, user: win`,
		`2026-08-09 18:35:02 DEBUG [42 1ms] router: match[3] process_path_regex=(?i)[/\\]discord\.exe$ => route(direct)`,
	} {
		noteEngineLine("singbox", line)
	}
	if n := hitsFor(ruleListApps, "discord.exe"); n != 1 {
		t.Errorf("discord.exe got %d hits, want 1", n)
	}
}

// An engine started before the upgrade keeps logging the rules it was given, and
// its matches still belong to somebody's line.
func TestLegacyProcessNameMatchesStillCount(t *testing.T) {
	withRuleLists(t, nil, nil, nil, []string{"curl"})
	for _, line := range []string{
		`+0700 2026-08-07 11:02:19 INFO [7 1ms] router: found process path: /usr/bin/curl, user: ubuntu`,
		`+0700 2026-08-07 11:02:19 DEBUG [7 1ms] router: match[0] process_name=curl => route(direct)`,
	} {
		noteEngineLine("singbox", line)
	}
	if n := hitsFor(ruleListApps, "curl"); n != 1 {
		t.Errorf("curl got %d hits, want 1", n)
	}
}

// sing-box on Windows ends the process line at the path, with no user.
func TestProcessRulesOnWindowsLinesWithoutAUser(t *testing.T) {
	withRuleLists(t, nil, nil, nil, []string{"curl.exe"})
	for _, line := range []string{
		`+0700 2026-09-26 23:46:32 INFO [1476556602 0ms] router: found process path: C:\Windows\System32\curl.exe`,
		`+0700 2026-09-26 23:46:32 DEBUG [1476556602 0ms] router: match[5] process_path_regex=(?i)[/\]curl\.exe$ => route(direct)`,
	} {
		noteEngineLine("singbox", line)
	}
	if n := hitsFor(ruleListApps, "curl.exe"); n != 1 {
		t.Errorf("curl.exe got %d hits, want 1", n)
	}
}
