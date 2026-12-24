package main

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"vair/helper/zapret"
)

// testBlobs stands in for Flowseal's bin/ folder.
func testBlobs() *Blobs {
	return &Blobs{Kind: map[string]string{
		"tls_clienthello_www_google_com.bin": "tls",
		"tls_clienthello_4pda_to.bin":        "tls",
		"tls_clienthello_www_sferum_ru.bin":  "tls",
		"quic_initial_www_google_com.bin":    "quic",
		"ACTIVE_DISCORD_UDP.bin":             "quic",
		"stun.bin":                           "stun",
	}}
}

// bat wraps profiles the way Flowseal's files do: a winws.exe line continued
// with ^, paths in %BIN% / %LISTS%.
func bat(profiles ...string) string {
	return "@echo off\r\nset \"BIN=%~dp0bin\\\"\r\nstart \"zapret: %~n0\" /min \"%BIN%winws.exe\" --wf-tcp=80,443 --wf-udp=443 ^\r\n" +
		strings.Join(profiles, " --new ^\r\n") + "\r\n"
}

func TestParseBatCommand(t *testing.T) {
	got, err := parseBatCommand(bat(
		`--filter-tcp=443 --hostlist="%LISTS%list-google.txt" --dpi-desync-fake-tls=^! --dpi-desync-fake-tls="%BIN%stun.bin"`,
		`--filter-udp=443`,
	))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--wf-tcp=80,443", "--wf-udp=443",
		"--filter-tcp=443", "--hostlist=lists/list-google.txt", "--dpi-desync-fake-tls=!", "--dpi-desync-fake-tls=bin/stun.bin",
		"--new", "--filter-udp=443"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseBatCommand =\n %q\nwant\n %q", got, want)
	}
	if _, err := parseBatCommand("echo nothing here"); err == nil {
		t.Error("a file with no winws.exe line was accepted")
	}
}

// generalBat is Flowseal's general.bat in miniature: every kind of profile it
// has — QUIC and TCP on the general list, voice, the discord.media ports, the
// YouTube list with --ip-id, and the ipset extras.
var generalBat = bat(
	`--filter-udp=443 --hostlist="%LISTS%list-general.txt" --hostlist="%LISTS%list-general-user.txt" --hostlist-exclude="%LISTS%list-exclude.txt" --dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin"`,
	`--filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun --dpi-desync=fake --dpi-desync-fake-discord="%BIN%ACTIVE_DISCORD_UDP.bin" --dpi-desync-fake-stun="%BIN%ACTIVE_DISCORD_UDP.bin" --dpi-desync-repeats=6`,
	`--filter-tcp=2053,2083,2087,2096,8443 --hostlist-domains=discord.media --dpi-desync=multisplit --dpi-desync-split-seqovl=681 --dpi-desync-split-pos=1 --dpi-desync-split-seqovl-pattern="%BIN%tls_clienthello_www_google_com.bin"`,
	`--filter-tcp=443 --hostlist="%LISTS%list-google.txt" --ip-id=zero --dpi-desync=fake,multisplit --dpi-desync-fooling=ts --dpi-desync-repeats=8 --dpi-desync-split-seqovl=681 --dpi-desync-split-pos=1 --dpi-desync-split-seqovl-pattern="%BIN%tls_clienthello_www_google_com.bin" --dpi-desync-fake-tls="%BIN%tls_clienthello_www_google_com.bin"`,
	`--filter-tcp=80,443 --hostlist="%LISTS%list-general.txt" --dpi-desync=multisplit --dpi-desync-split-seqovl=568 --dpi-desync-split-pos=1 --dpi-desync-split-seqovl-pattern="%BIN%tls_clienthello_4pda_to.bin"`,
	`--filter-udp=443 --ipset="%LISTS%ipset-all.txt" --dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin"`,
	`--filter-udp=%GameFilterUDP% --ipset="%LISTS%ipset-all.txt" --dpi-desync=fake --dpi-desync-repeats=12 --dpi-desync-any-protocol=1 --dpi-desync-fake-unknown-udp="%BIN%ACTIVE_DISCORD_UDP.bin" --dpi-desync-cutoff=n2`,
)

func TestPortGeneral(t *testing.T) {
	p, err := PortBat(generalBat, "Flowseal · general", "@test", testBlobs())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"--blob=fs_tls_clienthello_www_google_com:@bin/flowseal/tls_clienthello_www_google_com.bin",
		"#@sites *\n# Flowseal: --filter-udp=443",
		"--filter-udp=443 --filter-l7=quic\n  --payload=quic_initial --lua-desync=fake:blob=fs_quic_initial_www_google_com:repeats=6",
		"#@game\n",
		"--payload=discord_ip_discovery,stun --lua-desync=fake:blob=fs_active_discord_udp:repeats=6",
		"#@sites discord\n",
		"--filter-tcp=2053,2083,2087,2096,8443 --filter-l7=tls --out-range=-d10\n  --payload=tls_client_hello --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=fs_tls_clienthello_www_google_com\n",
		"#@sites youtube\n",
		// fooling and repeats on the fake only; ip_id on both.
		"--payload=tls_client_hello --lua-desync=fake:blob=fs_tls_clienthello_www_google_com:tcp_ts=-600000:ip_id=zero:repeats=8\n",
		"--payload=tls_client_hello --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=fs_tls_clienthello_www_google_com:ip_id=zero\n",
		"--filter-tcp=80,443 --filter-l7=http,tls --out-range=-d10\n  --payload=tls_client_hello,http_req --lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=fs_tls_clienthello_4pda_to\n",
		// The ipset profiles: address rules, and the game filter over them on
		// Flowseal's game ports with every protocol.
		"#@ipset\n# Flowseal: --filter-udp=443 --ipset=ipset-all.txt",
		"#@ipset game\n",
		"--filter-udp=1024-65535 --out-range=<n2\n  --payload=unknown --lua-desync=fake:blob=fs_active_discord_udp:payload=~empty:repeats=12\n",
		"#@end\n",
	} {
		if !strings.Contains(p.Text, want) {
			t.Errorf("preset lacks %q:\n%s", want, p.Text)
		}
	}
	if strings.Contains(p.Text, "\n--filter-udp=443 --ipset=") || strings.Contains(p.Text, " --ipset=lists/") {
		t.Error("an --ipset of Flowseal's own reached the strategy lines")
	}
	files := append([]string{}, p.Files...)
	sort.Strings(files)
	if want := []string{"ACTIVE_DISCORD_UDP.bin", "quic_initial_www_google_com.bin", "tls_clienthello_4pda_to.bin", "tls_clienthello_www_google_com.bin"}; !reflect.DeepEqual(files, want) {
		t.Errorf("files = %v, want %v", files, want)
	}

	// What the helper will do with it: the gate, the blob check, and a plan for
	// every service chosen — five profiles with the game filter on.
	if err := zapret.CheckBlobRefs([]byte(p.Text)); err != nil {
		t.Fatal(err)
	}
	plan, err := zapret.PlanPreset([]byte(p.Text), zapret.Selection{
		Services: []zapret.ServiceList{{ID: "discord", File: "lists/discord.txt"}, {ID: "youtube", File: "lists/youtube.txt"}},
		Game:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Groups) != 5 || len(plan.Blobs) != 4 {
		t.Errorf("plan: %d groups, %d blobs; want 5 and 4", len(plan.Groups), len(plan.Blobs))
	}
	// With the IP set turned on as well, its two sections join, with --ipset.
	withSet, err := zapret.PlanPreset([]byte(p.Text), zapret.Selection{
		Services: []zapret.ServiceList{{ID: "discord", File: "lists/discord.txt"}},
		Subnets:  []zapret.ServiceList{{ID: "fs-ipset", File: "lists/flowseal-ipset.txt"}},
		Game:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	args, err := zapret.BuildWinwsArgs(zapret.Command{Plan: withSet})
	if err != nil {
		t.Fatal(err)
	}
	if j := strings.Join(args, " "); strings.Count(j, "--ipset=lists/flowseal-ipset.txt") != 2 || !strings.Contains(j, "--wf-udp-out=443,1024-65535") {
		t.Errorf("the IP-set sections did not join as expected: %s", j)
	}
	if _, err := zapret.BuildWinwsArgs(zapret.Command{Plan: plan}); err != nil {
		t.Fatal(err)
	}
}

// zapret1's badseq moved seq and ack and put the timestamp option first; md5sig
// is tcp_md5; a fake list keeps its order per payload type, and a tls mod set
// after the last fake belongs to that fake only.
func TestPortFoolingAndFakes(t *testing.T) {
	p, err := PortBat(bat(
		`--filter-tcp=80,443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=11 --dpi-desync-fooling=badseq,md5sig --dpi-desync-fake-tls=0x00000000 --dpi-desync-fake-tls=^! --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com --dpi-desync-fake-http="%BIN%tls_clienthello_www_sferum_ru.bin"`,
	), "t", "@test", testBlobs())
	if err != nil {
		t.Fatal(err)
	}
	fool := ":tcp_seq=-10000:tcp_ack=-66000:tcp_ts_up:tcp_md5:repeats=11"
	for _, want := range []string{
		"--payload=tls_client_hello --lua-desync=fake:blob=0x00000000" + fool + "\n",
		"--payload=http_req --lua-desync=fake:blob=fs_tls_clienthello_www_sferum_ru" + fool + "\n",
		"--payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com" + fool + "\n",
		"--payload=tls_client_hello,http_req --lua-desync=multidisorder:pos=1,midsld\n",
	} {
		if !strings.Contains(p.Text, want) {
			t.Errorf("preset lacks %q:\n%s", want, p.Text)
		}
	}
	// The 0x00000000 fake comes before the built-in one, as in zapret1.
	if strings.Index(p.Text, "blob=0x00000000") > strings.Index(p.Text, "blob=fake_default_tls") {
		t.Error("the TLS fakes lost their order")
	}

	// An increment given; no fake file: zapret1's own fake with its default mods.
	p, err = PortBat(bat(
		`--filter-tcp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake,fakedsplit --dpi-desync-split-pos=1,midsld --dpi-desync-fooling=badseq --dpi-desync-badseq-increment=2 --dpi-desync-fakedsplit-pattern=0x00`,
	), "t", "@test", testBlobs())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,rndsni,dupsid:tcp_seq=2:tcp_ack=-66000:tcp_ts_up\n",
		// fakedsplit splits once (the first marker) and fools its own fakes.
		"--lua-desync=fakedsplit:pos=1:pattern=0x00:tcp_seq=2:tcp_ack=-66000:tcp_ts_up\n",
	} {
		if !strings.Contains(p.Text, want) {
			t.Errorf("preset lacks %q:\n%s", want, p.Text)
		}
	}
}

func TestPortHostfakesplitAndVoice(t *testing.T) {
	p, err := PortBat(bat(
		`--filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun,unknown --dpi-desync=fake --dpi-desync-any-protocol=1 --dpi-desync-fake-discord="%BIN%quic_initial_www_google_com.bin" --dpi-desync-fake-discord="%BIN%ACTIVE_DISCORD_UDP.bin" --dpi-desync-fake-stun="%BIN%ACTIVE_DISCORD_UDP.bin" --dpi-desync-fake-unknown-udp="%BIN%ACTIVE_DISCORD_UDP.bin" --dpi-desync-repeats=4 --dpi-desync-cutoff=n4`,
		`--filter-tcp=443 --hostlist="%LISTS%list-google.txt" --dpi-desync=fake,hostfakesplit --dpi-desync-fooling=ts --dpi-desync-hostfakesplit-mod=host=www.google.com,altorder=1 --dpi-desync-fake-tls="%BIN%stun.bin" --dpi-desync-fake-tls-mod=rnd`,
	), "t", "@test", testBlobs())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"--filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun,unknown --out-range=<n4\n",
		// discord: quic then ACTIVE; stun and unknown: ACTIVE — each type's order kept.
		"--payload=discord_ip_discovery --lua-desync=fake:blob=fs_quic_initial_www_google_com:payload=~empty:repeats=4\n  --payload=stun,unknown --lua-desync=fake:blob=fs_active_discord_udp:payload=~empty:repeats=4\n  --payload=discord_ip_discovery --lua-desync=fake:blob=fs_active_discord_udp:payload=~empty:repeats=4\n",
		"--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-600000\n",
		"altorder=1 has no zapret2 equivalent",
		// A tls mod on a fake that is not a ClientHello is dropped, and said so.
		"--lua-desync=fake:blob=fs_stun:tcp_ts=-600000\n",
		"skipped on bin/stun.bin",
	} {
		if !strings.Contains(p.Text, want) {
			t.Errorf("preset lacks %q:\n%s", want, p.Text)
		}
	}
}

// A strategy whose own TCP profile cannot be ported is not shipped as the rest
// of it under its name; an option the port does not know is an error, never
// dropped in silence.
func TestPortRefuses(t *testing.T) {
	alt5 := bat(
		`--filter-udp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake --dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin"`,
		`--filter-l3=ipv4 --filter-tcp=80,443 --dpi-desync=syndata,multidisorder`,
	)
	if _, err := PortBat(alt5, "t", "@test", testBlobs()); err == nil || !strings.Contains(err.Error(), "no host list") {
		t.Errorf("ALT5-like file: err = %v", err)
	}
	for _, b := range []string{
		bat(`--filter-tcp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake --dpi-desync-fooling=datanoack`),
		bat(`--filter-tcp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake --dpi-desync-autottl=2`),
		bat(`--filter-tcp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake --dpi-desync-fake-tls="%BIN%missing.bin"`),
		bat(`--filter-tcp=443 --hostlist="%LISTS%list-other.txt" --dpi-desync=fake`),
	} {
		if _, err := PortBat(b, "t", "@test", testBlobs()); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
}

func TestParseBatName(t *testing.T) {
	names := []string{"general (SIMPLE FAKE).bat", "general (ALT10).bat", "general (EXP).bat", "general.bat",
		"general (ALT2).bat", "general (FAKE TLS AUTO ALT).bat", "general (ALT).bat", "general (FAKE TLS AUTO).bat"}
	var metas []batMeta
	for _, n := range names {
		m, ok := parseBatName(n)
		if !ok {
			t.Fatalf("%q not parsed", n)
		}
		metas = append(metas, m)
	}
	sort.Slice(metas, func(i, j int) bool { return metas[i].less(metas[j]) })
	var ids []string
	for _, m := range metas {
		ids = append(ids, m.id)
	}
	want := []string{"fs-general", "fs-alt", "fs-alt2", "fs-alt10", "fs-fake-tls-auto", "fs-fake-tls-auto-alt", "fs-simple-fake", "fs-exp"}
	if !reflect.DeepEqual(ids, want) {
		t.Errorf("order = %v, want %v", ids, want)
	}
	if _, ok := parseBatName("service.bat"); ok {
		t.Error("service.bat taken for a strategy")
	}
}

func TestBlobKind(t *testing.T) {
	tls := append([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0, 0, 1, 3}, make([]byte, 5)...)
	stun := append([]byte{0, 1, 0, 0x50, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 20)...)
	quic := append([]byte{0xc3, 0, 0, 0, 1}, make([]byte, 1300)...)
	for _, c := range []struct {
		d    []byte
		want string
	}{{tls, "tls"}, {stun, "stun"}, {quic, "quic"}, {[]byte{0, 0, 0, 0}, "data"}} {
		if got := blobKind(c.d); got != c.want {
			t.Errorf("blobKind(%x…) = %s, want %s", c.d[:4], got, c.want)
		}
	}
}
