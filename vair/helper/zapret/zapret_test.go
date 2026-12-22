package zapret

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// signManifest makes a throwaway key and returns the public key (base64), the
// manifest bytes and the signature, so a test drives Verify end to end.
func signManifest(t *testing.T, m Manifest) (pub string, raw []byte, sig string) {
	t.Helper()
	pk, sk, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig = base64.StdEncoding.EncodeToString(ed25519.Sign(sk, raw))
	return base64.StdEncoding.EncodeToString(pk), raw, sig
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// goodManifest is a minimal but valid bundle: one preset, one service, the two
// Lua files a preset references, all listed with real checksums.
func goodManifest() (Manifest, map[string][]byte) {
	files := map[string][]byte{
		"presets/general.txt":    []byte("--new\n--filter-tcp=443\n--hostlist=lists/youtube.txt\n--lua-desync=multisplit:pos=1\n"),
		"lists/youtube.txt":      []byte("youtube.com\n"),
		"lua/zapret-lib.lua":     []byte("-- lib\n"),
		"lua/zapret-antidpi.lua": []byte("-- antidpi\n"),
	}
	fsum := map[string]string{}
	for p, b := range files {
		fsum[p] = sha(b)
	}
	m := Manifest{
		Version:   "2026.10.24",
		LuaCompat: 6,
		Archive:   "", // set by the test when it has an archive
		Presets:   []Preset{{ID: "general", Name: map[string]string{"en": "General"}, File: "presets/general.txt"}},
		Services:  []DomSet{{ID: "youtube", Name: map[string]string{"en": "YouTube"}, File: "lists/youtube.txt"}},
		Files:     fsum,
	}
	return m, files
}

func TestVerifyRoundTrip(t *testing.T) {
	m, _ := goodManifest()
	pub, raw, sig := signManifest(t, m)
	got, err := VerifyWith(pub, raw, sig)
	if err != nil {
		t.Fatalf("good manifest rejected: %v", err)
	}
	if got.Version != "2026.10.24" {
		t.Errorf("version = %q", got.Version)
	}
	if _, ok := got.Preset("general"); !ok {
		t.Error("preset general not found")
	}
	if _, ok := got.Service("youtube"); !ok {
		t.Error("service youtube not found")
	}
}

func TestVerifyRejects(t *testing.T) {
	m, _ := goodManifest()
	pub, raw, sig := signManifest(t, m)

	t.Run("tampered manifest", func(t *testing.T) {
		bad := append([]byte{}, raw...)
		bad[len(bad)-3] ^= 0x20 // flip a byte; the signature no longer matches
		if _, err := VerifyWith(pub, bad, sig); err == nil {
			t.Fatal("accepted a tampered manifest")
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		other, _, _ := signManifest(t, m)
		if _, err := VerifyWith(other, raw, sig); err == nil {
			t.Fatal("accepted a signature from another key")
		}
	})
	t.Run("empty key verifies nothing", func(t *testing.T) {
		if _, err := VerifyWith("", raw, sig); err == nil {
			t.Fatal("an empty key accepted a bundle")
		}
	})
	t.Run("garbage signature", func(t *testing.T) {
		if _, err := VerifyWith(pub, raw, "not base64!!"); err == nil {
			t.Fatal("accepted a non-base64 signature")
		}
	})
}

func TestVerifySanity(t *testing.T) {
	// Each of these is a well-signed manifest that is nonetheless malformed; the
	// signature passes, sanity must not.
	cases := map[string]func(*Manifest){
		"no version": func(m *Manifest) { m.Version = "" },
		"no presets": func(m *Manifest) { m.Presets = nil },
		"preset path climbs": func(m *Manifest) {
			m.Presets[0].File = "../etc/passwd"
		},
		"absolute file key": func(m *Manifest) { m.Files["/etc/passwd"] = "00" },
		"preset file not listed": func(m *Manifest) {
			m.Presets[0].File = "presets/ghost.txt"
		},
		"bad id": func(m *Manifest) { m.Presets[0].ID = "Has Spaces" },
		"duplicate service": func(m *Manifest) {
			m.Services = append(m.Services, m.Services[0])
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			m, _ := goodManifest()
			mutate(&m)
			pub, raw, sig := signManifest(t, m)
			if _, err := VerifyWith(pub, raw, sig); err == nil {
				t.Fatal("accepted a manifest that should fail sanity")
			}
		})
	}
}

func TestVerifyArchiveAndFile(t *testing.T) {
	m, files := goodManifest()
	archive := []byte("pretend this is a tar.gz")
	m.Archive = sha(archive)
	pub, raw, sig := signManifest(t, m)
	got, err := VerifyWith(pub, raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.VerifyArchive(archive); err != nil {
		t.Errorf("good archive rejected: %v", err)
	}
	if err := got.VerifyArchive([]byte("tampered")); err == nil {
		t.Error("accepted an archive with the wrong checksum")
	}
	for p, b := range files {
		if err := got.VerifyFile(p, b); err != nil {
			t.Errorf("good file %q rejected: %v", p, err)
		}
		if err := got.VerifyFile(p, append(b, 'x')); err == nil {
			t.Errorf("accepted %q with the wrong checksum", p)
		}
	}
	if err := got.VerifyFile("lists/not-listed.txt", []byte("x")); err == nil {
		t.Error("accepted a file the manifest does not list")
	}
}

func TestParsePresetAccepts(t *testing.T) {
	preset := `
# Preset: General
--new
--filter-tcp=443 --hostlist=lists/youtube.txt
--lua-init=@lua/zapret-lib.lua
--lua-desync=multisplit:pos=1,midsld
--blob=fake_tls:@files/tls_clienthello_vk_com.bin
--new
--filter-udp=443 --ipset=lists/discord-ip.txt
--lua-desync=fake:blob=fake_tls:ip_ttl=4
`
	args, err := ParsePreset([]byte(preset))
	if err != nil {
		t.Fatalf("good preset rejected: %v", err)
	}
	// A couple of spot checks that tokenisation kept values whole.
	joined := strings.Join(args, "\n")
	for _, want := range []string{"--hostlist=lists/youtube.txt", "--lua-desync=multisplit:pos=1,midsld", "--blob=fake_tls:@files/tls_clienthello_vk_com.bin"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing token %q in %v", want, args)
		}
	}
}

func TestParsePresetRejects(t *testing.T) {
	cases := map[string]string{
		"config file":        "@C:\\windows\\system32\\evil.txt",
		"debug to file":      "--new\n--debug=@C:\\out.log",
		"writable dir":       "--new\n--writable=C:\\temp",
		"chdir":              "--new\n--chdir=C:\\",
		"wf-save":            "--new\n--wf-save=C:\\filter.txt",
		"hostlist escape":    "--new\n--hostlist=../../../etc/passwd",
		"hostlist absolute":  "--new\n--hostlist=/etc/passwd",
		"hostlist drive":     "--new\n--hostlist=C:\\secrets.txt",
		"hostlist backslash": "--new\n--hostlist=lists\\..\\..\\x.txt",
		"inline lua":         "--new\n--lua-init=os.execute('calc')",
		"lua not in bundle":  "--new\n--lua-init=@../x.lua",
		"unknown option":     "--new\n--make-coffee=1",
		"bare argument":      "--new\nplease",
		"blob bad path":      "--new\n--blob=x:@../y.bin",
		"blob bad name":      "--new\n--blob=has space:0xAA",
		"user option":        "--new\n--user=root",
		"qnum":               "--new\n--qnum=200",
		"raw filter file":    "--new\n--wf-raw-filter=@C:\\filter.txt",
		"raw part file":      "--new\n--wf-raw-part=@evil.txt",
		"unterminated quote": "--new\n--name=\"oops",
	}
	for name, preset := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePreset([]byte(preset)); err == nil {
				t.Fatalf("accepted a preset that should be refused:\n%s", preset)
			}
		})
	}
}

func TestTokenizePresetComments(t *testing.T) {
	args, err := ParsePreset([]byte("--new # trailing comment\n--filter-tcp=443\n#whole line\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 2 || args[0] != "--new" || args[1] != "--filter-tcp=443" {
		t.Errorf("comment handling wrong: %v", args)
	}
}

func TestCleanDomain(t *testing.T) {
	ok := []struct{ in, want string }{
		{"youtube.com", "youtube.com"},
		{"  YouTube.COM ", "youtube.com"},
		// The hostlist has no wildcards: a "*." line matches nothing, while the
		// bare name already covers its subdomains. So the prefix is dropped.
		{"*.googlevideo.com", "googlevideo.com"},
		{"*.Sub.Example.org", "sub.example.org"},
		{"sub.domain.example.co.uk", "sub.domain.example.co.uk"},
		{"xn--80ak6aa92e.com", "xn--80ak6aa92e.com"},
		{"a_b.example.com", "a_b.example.com"},
	}
	for _, c := range ok {
		got, err := CleanDomain(c.in)
		if err != nil {
			t.Errorf("%q rejected: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("%q -> %q, want %q", c.in, got, c.want)
		}
	}
	bad := []string{
		"", "*", "*.", "*foo.com", "a.*.b.com", "foo.*.com",
		"no-tld", "has space.com", "https://x.com", "x.com/path",
		"x.com:443", "user@x.com", "-bad.com", "bad-.com",
		"пример.рф", "a..b.com", strings.Repeat("a", 64) + ".com",
	}
	for _, d := range bad {
		if _, err := CleanDomain(d); err == nil {
			t.Errorf("accepted bad domain %q", d)
		}
	}
}

func TestCleanDomainsDedupAndCap(t *testing.T) {
	got, err := CleanDomains([]string{"a.com", "A.COM", "b.com", "a.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "a.com" || got[1] != "b.com" {
		t.Errorf("dedup/order wrong: %v", got)
	}
	big := make([]string, 10001)
	for i := range big {
		big[i] = "x.com"
	}
	if _, err := CleanDomains(big); err == nil {
		t.Error("accepted a list over the cap")
	}
	if _, err := CleanDomains([]string{"ok.com", "bad domain"}); err == nil {
		t.Error("accepted a list with a bad entry")
	}
}

func TestCheckServiceIDs(t *testing.T) {
	have := map[string]bool{"youtube": true, "discord": true}
	resolve := func(id string) bool { return have[id] }
	if err := CheckServiceIDs([]string{"youtube", "discord"}, resolve); err != nil {
		t.Errorf("good ids rejected: %v", err)
	}
	if err := CheckServiceIDs([]string{"youtube", "ghost"}, resolve); err == nil {
		t.Error("accepted an id no bundle defines")
	}
	if err := CheckServiceIDs([]string{"Bad ID"}, resolve); err == nil {
		t.Error("accepted a malformed id")
	}
}

func TestBundleRel(t *testing.T) {
	ok := []string{"lists/youtube.txt", "lua/zapret-lib.lua", "a/b/c.bin", "file.txt"}
	for _, p := range ok {
		if _, err := BundleRel(p); err != nil {
			t.Errorf("%q rejected: %v", p, err)
		}
	}
	bad := []string{
		"", "/etc/passwd", "../x", "a/../../x", "C:\\x", "c:x",
		"a\\b", "~short", "a/./b", "a/../b", "trail./x", "x /y",
		"a\x00b", "a/b.",
	}
	for _, p := range bad {
		if _, err := BundleRel(p); err == nil {
			t.Errorf("accepted bad path %q", p)
		}
	}
}
