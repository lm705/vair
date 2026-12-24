package zapret

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseAndMergePorts(t *testing.T) {
	got := ParsePorts("443, 19294-19344,50000-50100,~80,*,0,70000,9-3,x")
	want := []PortRange{{443, 443}, {19294, 19344}, {50000, 50100}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParsePorts = %v, want %v", got, want)
	}
	// Overlapping and adjacent ranges join; the result is sorted.
	merged := MergePorts(Ports(443, 80), ParsePorts("81-90,85-100"), Ports(443, 101))
	if s := PortList(merged); s != "80-101,443" {
		t.Errorf("MergePorts = %q, want 80-101,443", s)
	}
	if MergePorts() != nil {
		t.Error("MergePorts of nothing is not nil")
	}
}

const presetWithGame = `# site strategy
--filter-tcp=443 --filter-l7=tls --lua-desync=multisplit:pos=1 --new
--filter-udp=443 --filter-l7=quic --lua-desync=fake:blob=fake_default_quic:repeats=6 --new
#@game
--filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun --lua-desync=fake:blob=0x00:repeats=6 --new
#@end
`

func TestHasGameSection(t *testing.T) {
	if !HasGameSection([]byte(presetWithGame)) {
		t.Error("the game section was not seen")
	}
	// A preset without the markers, and one whose section holds only a comment,
	// have none.
	if HasGameSection([]byte("--filter-tcp=443 --new\n")) {
		t.Error("a preset without a game section reports one")
	}
	if HasGameSection([]byte("--new\n#@game\n# nothing yet\n#@end\n")) {
		t.Error("an empty game section counts as one")
	}
	// CRLF line endings do not hide the markers.
	if !HasGameSection([]byte(strings.ReplaceAll(presetWithGame, "\n", "\r\n"))) {
		t.Error("the markers are missed with CRLF line endings")
	}
}

// profilesOf splits built args into profiles, leaving out the globals.
func profilesOf(args []string) []string {
	var out []string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.Join(cur, " "))
			cur = nil
		}
	}
	for _, a := range args {
		if a == "--new" {
			flush()
			continue
		}
		if strings.HasPrefix(a, "--lua-init") || strings.HasPrefix(a, "--wf-") || strings.HasPrefix(a, "--blob=") || strings.HasPrefix(a, "--qnum=") {
			continue
		}
		cur = append(cur, a)
	}
	flush()
	return out
}

// The game section runs without the site hostlists — its packets carry no host
// name, and a profile with a hostlist never matches those — and its ports join
// the capture only when it is on.
func TestGameSectionGetsNoHostlistAndWidensTheCapture(t *testing.T) {
	sel := Selection{Services: []ServiceList{{ID: "discord", File: "lists/discord.txt"}}}
	offPlan, err := PlanPreset([]byte(presetWithGame), sel)
	if err != nil {
		t.Fatal(err)
	}
	off, err := BuildWinwsArgs(Command{Plan: offPlan})
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(off, " "); strings.Contains(joined, "discord,stun") || !strings.Contains(joined, "--wf-udp-out=443 ") {
		t.Errorf("game filter off still carries the game section or its ports:\n%s", joined)
	}

	sel.Game = true
	onPlan, err := PlanPreset([]byte(presetWithGame), sel)
	if err != nil {
		t.Fatal(err)
	}
	on, err := BuildWinwsArgs(Command{Plan: onPlan})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(on, " ")
	if !strings.Contains(joined, "--wf-udp-out=443,19294-19344,50000-50100") {
		t.Errorf("the game ports are not in the capture:\n%s", joined)
	}
	if !strings.Contains(joined, "--wf-tcp-out=80,443") {
		t.Errorf("the tcp capture changed:\n%s", joined)
	}
	profiles := profilesOf(on)
	if len(profiles) != 3 {
		t.Fatalf("want 3 profiles, got %d: %v", len(profiles), profiles)
	}
	for i, p := range profiles {
		has := strings.Contains(p, "--hostlist=lists/discord.txt")
		isGame := strings.Contains(p, "discord,stun")
		if isGame && has {
			t.Errorf("profile %d (game) got the hostlist: %v", i, p)
		}
		if !isGame && !has {
			t.Errorf("profile %d (site) lost the hostlist: %v", i, p)
		}
	}

	// The same holds for nfqws2, whose capture is asked for separately.
	if _, err := BuildNfqwsArgs(NfqwsCommand{Plan: onPlan, QueueNum: 200}); err != nil {
		t.Fatal(err)
	}
	tcp, udp := PlanCapturePorts(onPlan)
	if PortList(tcp) != "80,443" || PortList(udp) != "443,19294-19344,50000-50100" {
		t.Errorf("CapturePorts = %s / %s", PortList(tcp), PortList(udp))
	}
}

const presetWithSites = `# a blob, declared once for every section
--blob=fs_google:@bin/tls_clienthello_www_google_com.bin
#@sites discord
--filter-tcp=2053,8443 --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=fs_google --new
#@sites youtube
--filter-tcp=443 --lua-desync=hostfakesplit:host=www.google.com --new
#@sites *
--filter-tcp=80,443 --lua-desync=multisplit:pos=1 --new
#@game
--filter-udp=50000-50100 --filter-l7=discord,stun --lua-desync=fake:blob=0x00:repeats=6 --new
#@end
--filter-udp=443 --filter-l7=quic --lua-desync=fake:blob=fake_default_quic:repeats=6 --new
`

// A "#@sites" section gets only the lists of the services it names, and only
// when they are chosen; "*" and the unmarked part get every chosen list plus
// the user's own; the file's order is kept, so a service's own profile comes
// before the fallback that also lists it.
func TestPlanPresetSites(t *testing.T) {
	sel := Selection{
		Services: []ServiceList{{ID: "discord", File: "lists/discord.txt"}, {ID: "youtube", File: "lists/youtube.txt"}},
		Own:      "/run/vair/own.txt",
	}
	plan, err := PlanPreset([]byte(presetWithSites), sel)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plan.Blobs, []string{"--blob=fs_google:@bin/tls_clienthello_www_google_com.bin"}) {
		t.Errorf("blobs = %v", plan.Blobs)
	}
	args, err := BuildWinwsArgs(Command{Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	ps := profilesOf(args)
	want := []struct{ has, not []string }{
		{[]string{"2053,8443", "--hostlist=lists/discord.txt"}, []string{"youtube.txt", "own.txt"}},
		{[]string{"hostfakesplit", "--hostlist=lists/youtube.txt"}, []string{"discord.txt", "own.txt"}},
		{[]string{"--filter-tcp=80,443", "discord.txt", "youtube.txt", "own.txt"}, nil},
		{[]string{"quic", "discord.txt", "youtube.txt", "own.txt"}, nil},
	}
	if len(ps) != len(want) {
		t.Fatalf("want %d profiles (game filter off), got %d:\n%s", len(want), len(ps), strings.Join(ps, "\n"))
	}
	for i, w := range want {
		for _, h := range w.has {
			if !strings.Contains(ps[i], h) {
				t.Errorf("profile %d lacks %q: %s", i, h, ps[i])
			}
		}
		for _, n := range w.not {
			if strings.Contains(ps[i], n) {
				t.Errorf("profile %d has %q: %s", i, n, ps[i])
			}
		}
	}
	// The blob is a global: in front of the profiles, once.
	joined := strings.Join(args, " ")
	if strings.Count(joined, "--blob=") != 1 || strings.Index(joined, "--blob=") > strings.Index(joined, "--new") {
		t.Errorf("the blob is not one global in front: %s", joined)
	}

	// YouTube not chosen: its section is left out, the others stay.
	plan, err = PlanPreset([]byte(presetWithSites), Selection{Services: sel.Services[:1]})
	if err != nil {
		t.Fatal(err)
	}
	args, _ = BuildWinwsArgs(Command{Plan: plan})
	if j := strings.Join(args, " "); strings.Contains(j, "hostfakesplit") || strings.Contains(j, "youtube") {
		t.Errorf("the youtube section ran without youtube chosen: %s", j)
	}
	// Only the user's own domains: the named sections drop out, "*" carries them.
	plan, err = PlanPreset([]byte(presetWithSites), Selection{Own: "/run/vair/own.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(profilesOf(mustWinws(t, plan))); n != 2 {
		t.Errorf("own domains only: want the 2 fallback profiles, got %d", n)
	}
	// A preset of named sections only has nothing for an unnamed choice.
	only := "#@sites youtube\n--filter-tcp=443 --lua-desync=multisplit --new\n"
	if _, err := PlanPreset([]byte(only), Selection{Services: sel.Services[:1]}); err == nil {
		t.Error("a plan with no site profile was accepted")
	}
}

func mustWinws(t *testing.T, p Plan) []string {
	t.Helper()
	args, err := BuildWinwsArgs(Command{Plan: p})
	if err != nil {
		t.Fatal(err)
	}
	return args
}

func TestPresetSectionsMarkers(t *testing.T) {
	ids, err := PresetServices([]byte(presetWithSites))
	if err != nil || !reflect.DeepEqual(ids, []string{"discord", "youtube"}) {
		t.Errorf("PresetServices = %v, %v", ids, err)
	}
	for _, bad := range []string{
		"#@sites\n--new\n",           // names nothing
		"#@sites Discord!\n--new\n",  // not an id
		"#@sites discord *\n--new\n", // * among ids
		"#@sitez discord\n--new\n",   // a marker this build does not know
		"#@game extra\n--new\n",      // likewise
	} {
		if _, err := PresetSections([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// "#@sites *" is the unmarked part, written out.
	secs, err := PresetSections([]byte("#@sites *\n--new\n"))
	if err != nil || len(secs) != 2 || secs[1].Sites != nil {
		t.Errorf("#@sites * = %+v, %v", secs, err)
	}
}

func TestCheckBlobRefs(t *testing.T) {
	if err := CheckBlobRefs([]byte(presetWithSites)); err != nil {
		t.Errorf("a preset with declared and built-in blobs was refused: %v", err)
	}
	for _, bad := range []string{
		"--filter-tcp=443 --lua-desync=fake:blob=fs_missing --new\n",
		"--filter-tcp=443 --lua-desync=multisplit:seqovl=5:seqovl_pattern=nope --new\n",
		"--filter-tcp=443 --lua-desync=fakedsplit:pattern=nope --new\n",
	} {
		if err := CheckBlobRefs([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// A function that writes a blob by that name is not a reader.
	ok := "--filter-tcp=443 --lua-desync=tls_client_hello_clone:blob=mine --lua-desync=fake:blob=0x00 --new\n"
	if err := CheckBlobRefs([]byte(ok)); err != nil {
		t.Errorf("tls_client_hello_clone's blob was taken for a read: %v", err)
	}
}

// A site preset that does not end on --new must not swallow the game section's
// first options into its last profile.
func TestJoinProfilesStartsAFreshProfile(t *testing.T) {
	got := joinProfiles([]string{"--filter-tcp=443", "--hostlist=a"}, []string{"--filter-udp=50000"})
	want := []string{"--filter-tcp=443", "--hostlist=a", "--new", "--filter-udp=50000"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("joinProfiles = %v, want %v", got, want)
	}
	already := joinProfiles([]string{"--filter-tcp=443", "--new"}, []string{"--filter-udp=50000"})
	if n := strings.Count(strings.Join(already, " "), "--new"); n != 1 {
		t.Errorf("a second --new was added: %v", already)
	}
}

func TestCheckCompat(t *testing.T) {
	m := &Manifest{LuaCompat: EngineLuaCompat, MinVair: "3.0.0"}
	if err := m.CheckCompat("3.0.0"); err != nil {
		t.Errorf("a matching bundle was refused: %v", err)
	}
	if err := m.CheckCompat("3.1.2"); err != nil {
		t.Errorf("a newer Vair was refused: %v", err)
	}
	if err := m.CheckCompat("2.7.1"); err == nil {
		t.Error("a bundle that needs a newer Vair was accepted")
	}
	if err := m.CheckCompat("3.0"); err != nil {
		t.Errorf("3.0 is not older than 3.0.0: %v", err)
	}
	// A development build has no release number to compare.
	if err := m.CheckCompat("dev"); err != nil {
		t.Errorf("a development build was refused: %v", err)
	}
	if err := (&Manifest{LuaCompat: EngineLuaCompat}).CheckCompat("2.0.0"); err != nil {
		t.Errorf("a bundle with no min_vair was refused: %v", err)
	}
	for _, lc := range []int{0, EngineLuaCompat - 1, EngineLuaCompat + 1} {
		if err := (&Manifest{LuaCompat: lc}).CheckCompat("3.0.0"); err == nil {
			t.Errorf("lua_compat %d was accepted by an engine of generation %d", lc, EngineLuaCompat)
		}
	}
}

func TestParseHostlist(t *testing.T) {
	got := ParseHostlist([]byte("# a comment\r\n\r\nDiscord.com\r\n^exact.example.org\n!excluded.example\n10.0.0.0/8\n2001:db8::1\ndiscord.com\n*.media.example\nnot a domain\n"))
	want := []string{"discord.com", "exact.example.org", "media.example"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseHostlist = %v, want %v", got, want)
	}
}

func TestCheckURLShape(t *testing.T) {
	for _, u := range []string{"https://discord.com/", "https://www.youtube.com/", "https://i.ytimg.com/vi/x/default.jpg"} {
		if err := checkURLShape(u); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, u := range []string{"http://discord.com/", "https://", "https://bad host/", "https://xn--e1afmkfd.xn--p1ai/\x00", "https://" + strings.Repeat("a", 210) + ".com/", "https://пример.рф/"} {
		if err := checkURLShape(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestUsesTCPTimestamps(t *testing.T) {
	yes := []string{"--filter-tcp=443", "--lua-desync=fake:blob=x:tcp_ts=-600000:repeats=6", "--new"}
	no := []string{"--lua-desync=fake:blob=x:tcp_seq=-10000:tcp_ack=-66000:tcp_ts_up", "--lua-desync=multisplit:pos=1", "--comment=tcp_ts=1"}
	if !UsesTCPTimestamps(yes) {
		t.Error("tcp_ts= was not seen")
	}
	if UsesTCPTimestamps(no) {
		t.Error("tcp_ts_up or a non-desync option was taken for tcp_ts=")
	}
}

const presetWithIPSet = `--filter-tcp=443 --lua-desync=multisplit --new
#@ipset
--filter-udp=443 --filter-l7=quic --lua-desync=fake:blob=fake_default_quic --new
#@ipset game
--filter-udp=1024-65535 --lua-desync=fake:blob=0x00:payload=~empty --new
#@end
`

// IP-set sections run only with an IP set chosen — and "game" ones only with
// the game filter too — and get --ipset in place of a hostlist.
func TestPlanPresetIPSet(t *testing.T) {
	if !HasIPSetSection([]byte(presetWithIPSet)) || HasGameSection([]byte(presetWithIPSet)) {
		t.Error("the flags are wrong: an \"#@ipset game\" section is an IP-set section, not a game section")
	}
	svc := []ServiceList{{ID: "discord", File: "lists/discord.txt"}}
	set := []ServiceList{{ID: "fs-ipset", File: "lists/ips.txt"}}
	count := func(sel Selection) (groups, ipsets int, joined string) {
		t.Helper()
		p, err := PlanPreset([]byte(presetWithIPSet), sel)
		if err != nil {
			t.Fatal(err)
		}
		args, err := BuildWinwsArgs(Command{Plan: p})
		if err != nil {
			t.Fatal(err)
		}
		j := strings.Join(args, " ")
		return len(p.Groups), strings.Count(j, "--ipset=lists/ips.txt"), j
	}
	if g, n, _ := count(Selection{Services: svc}); g != 1 || n != 0 {
		t.Errorf("no IP set chosen: %d groups, %d --ipset; want 1 and 0", g, n)
	}
	if g, n, j := count(Selection{Services: svc, Subnets: set}); g != 2 || n != 1 || strings.Contains(j, "1024-65535") {
		t.Errorf("IP set without the game filter: %d groups, %d --ipset: %s", g, n, j)
	}
	if g, n, j := count(Selection{Services: svc, Subnets: set, Game: true}); g != 3 || n != 2 || !strings.Contains(j, "--wf-udp-out=443,1024-65535") {
		t.Errorf("IP set with the game filter: %d groups, %d --ipset: %s", g, n, j)
	}
	// Only an IP set chosen is a choice too: the address profiles run.
	if g, _, j := count(Selection{Subnets: set}); g != 1 || strings.Contains(j, "--hostlist=") {
		t.Errorf("IP set alone: %d groups: %s", g, j)
	}
	// A preset's own --ipset is the service's to set, not the preset's.
	p, _ := PlanPreset([]byte("--filter-tcp=443 --ipset=lists/x.txt --lua-desync=multisplit --new\n"), Selection{Services: svc})
	if args, _ := BuildWinwsArgs(Command{Plan: p}); strings.Contains(strings.Join(args, " "), "lists/x.txt") {
		t.Error("a preset's own --ipset survived")
	}
}
