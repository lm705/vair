package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Chromium's settings file is read for its secure DNS and nothing else: the
// accounts and profiles in the same file never reach the line.
func TestChromiumDoHReadsOneSetting(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "Local State"), []byte(`{"profile":{"info_cache":{"Default":{"user_name":"someone@example.com","name":"Anna"}}},
		"dns_over_https":{"mode":"secure","templates":"https://dns.example.net/dns-query{?dns}"}}`), 0o600)
	line, ok := chromiumDoH("Chrome", dir)
	if !ok || !strings.Contains(line, "secure DNS secure, server https://dns.example.net/dns-query") {
		t.Fatalf("line %q", line)
	}
	if strings.Contains(line, "someone") || strings.Contains(line, "Anna") {
		t.Errorf("more than the setting: %q", line)
	}
	if _, ok := chromiumDoH("Edge", filepath.Join(dir, "none")); ok {
		t.Error("a browser that is not there has a line")
	}
}

func TestFirefoxTRR(t *testing.T) {
	p := filepath.Join(t.TempDir(), "prefs.js")
	os.WriteFile(p, []byte("user_pref(\"browser.startup.homepage\", \"https://example.org/\");\nuser_pref(\"network.trr.mode\", 3);\nuser_pref(\"network.trr.uri\", \"https://dns.example.net/abc\");\n"), 0o600)
	mode, uri := firefoxTRR(p)
	if mode != "3" || uri != "https://dns.example.net/abc" {
		t.Fatalf("mode %q uri %q", mode, uri)
	}
}

// A configuration's link is kept in the settings by value — the favourites,
// the last connection — and holds the server's id and keys: only its protocol
// reaches the report.
func TestSettingsHideShareLinks(t *testing.T) {
	in := map[string]any{
		"favorites":          []any{"vless://a34b5e88-cf0d-4c01-8199-2d1002d3c787@203.0.113.7:8443?security=reality&pbk=p9ISfhV0uZpKSgrK", "ss://YWVzLTI1Ni1nY206c2VjcmV0@198.51.100.2:8388#x"},
		"last_connected_raw": "VMESS://eyJhZGQiOiIxOTguNTEuMTAwLjMiLCJpZCI6IngifQ==",
		"nested":             map[string]any{"chain": []any{"wg://key@198.51.100.4:51820", "vair-json://eyJ0eXBlIjoic3NoIn0="}},
		"tunnel_check_url":   "https://www.gstatic.com/generate_204",
		"theme":              "dark",
	}
	hideLinks(in)
	b, _ := json.Marshal(in)
	got := string(b)
	for _, leak := range []string{"a34b5e88", "pbk=", "YWVzLTI1", "eyJhZGQi", "key@", "eyJ0eXBl"} {
		if strings.Contains(got, leak) {
			t.Errorf("%q is left: %s", leak, got)
		}
	}
	for _, want := range []string{`"vless://‹config›"`, `"ss://‹config›"`, `"vmess://‹config›"`, `"wg://‹config›"`, `"vair-json://‹config›"`, "https://www.gstatic.com/generate_204", `"dark"`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s missing: %s", want, got)
		}
	}
}

// The end of the log goes on into the file it was before: right after the log
// is started anew there is next to nothing in the current one.
func TestTheLogTailSpansTheTwoFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vair.log")
	if got := tailFile(path, 3); !strings.Contains(got, "could not be read") {
		t.Errorf("no log: %q", got)
	}
	os.WriteFile(path+".1", []byte("a\nb\nc\n"), 0o600)
	os.WriteFile(path, []byte("d\n"), 0o600)
	if got := tailFile(path, 3); got != "b\nc\nd\n" {
		t.Errorf("tail %q, want b c d", got)
	}
}
