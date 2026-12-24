package enginecfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// geoFixture writes a database with these categories, each with some weight
// after its name, the way xray's files are laid out.
func geoFixture(t *testing.T, dir, file string, codes ...string) {
	t.Helper()
	var b []byte
	varint := func(n int) []byte {
		var v []byte
		for n > 127 {
			v = append(v, byte(n)|128)
			n >>= 7
		}
		return append(v, byte(n))
	}
	for _, c := range codes {
		in := append(append([]byte{0x0a}, varint(len(c))...), c...)
		in = append(append(append(in, 0x12), varint(300)...), make([]byte, 300)...)
		b = append(append(append(b, 0x0a), varint(len(in))...), in...)
	}
	if err := os.WriteFile(filepath.Join(dir, file), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// A category the databases do not have is left out of xray's rules, and the
// rule with it when nothing else is in it: xray does not start on one.
func TestMissingCategoriesAreLeftOut(t *testing.T) {
	dir := t.TempDir()
	geoFixture(t, dir, "geosite.dat", "GOOGLE", "GEOLOCATION-!CN", "CATEGORY-RU")
	geoFixture(t, dir, "geoip.dat", "PRIVATE", "RU")
	for entry, missing := range map[string]bool{
		"geosite:google": false, "geosite:google@ads": false, "geosite:geolocation-!cn": false, "geosite:gogle": true,
		"geosite:!cn": true, "geoip:ru": false, "geoip:!ru": false, "!geoip:ru": false, "geoip:zz": true,
		"ext:nofile.dat:x": true, "ext:geosite.dat:google": false, "ext-ip:geoip.dat:!ru": false, "example.com": false, "1.2.3.4": false,
	} {
		if got := geoMissing(dir, entry); got != missing {
			t.Errorf("%s: missing = %v, want %v", entry, got, missing)
		}
	}
	if geoMissing("", "geosite:gogle") || geoMissing(t.TempDir(), "geosite:gogle") {
		t.Error("an entry was refused without a database to look in")
	}

	s := &Session{RuleSetDir: dir, Mode: "only_blocked", Direct: []string{"geosite:gogle", "geosite:google", "example.com"}, Block: []string{"geoip:zz"}, CheckIPHost: "ip.example"}
	rules := e26ToJSON(s.xrayRouting()["rules"])
	for _, w := range []string{`"domain":["geosite:google","domain:example.com"]`, `"geoip:private"`, `"domain:ip.example"`} {
		if !strings.Contains(rules, w) {
			t.Errorf("no %s in %s", w, rules)
		}
	}
	for _, w := range []string{"gogle\"", "geoip:zz", "ext:", `"block"`} {
		if strings.Contains(rules, w) {
			t.Errorf("%s is still in %s", w, rules)
		}
	}

	// A list that has come since is used at the next connection.
	geoFixture(t, dir, "geosite-ru-blocked.dat", "RU-BLOCKED")
	geoFixture(t, dir, "geoip-ru-blocked.dat", "RU-BLOCKED")
	if rules := e26ToJSON(s.xrayRouting()["rules"]); !strings.Contains(rules, "ext:geosite-ru-blocked.dat") || !strings.Contains(rules, "ext:geoip-ru-blocked.dat") {
		t.Errorf("the downloaded lists are not used: %s", rules)
	}

	// The settings screen says so as the line is typed.
	cs := CheckRules(dir, []string{"geosite:gogle", "geosite:google"})
	if cs[0].Error != "category" || cs[1].Error != "" {
		t.Errorf("%+v", cs)
	}
	c := CheckRulesJSON(dir, `[{"domain":["geosite:gogle","a.com"],"outboundTag":"direct"}]`)
	if c.Rules != 1 || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "geosite:gogle") {
		t.Errorf("%+v", c)
	}
}
