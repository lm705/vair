package settings

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestTheDefaults(t *testing.T) {
	want := Settings{Mode: Everything, TunnelDNS: "auto", DirectDNS: "https://9.9.9.9/dns-query", IPv6: "blocked",
		Fingerprint: "chrome", Share: Share{Port: DefaultSharePort}}
	for name, s := range map[string]Settings{
		"nothing set": {},
		"nonsense": {Mode: "sideways", Countries: []string{"xx"}, TunnelDNS: "tls://", DirectDNS: "udp://dns.example", IPv6: "sometimes",
			Fingerprint: "netscape", Mux: -1, Auto: Auto{Slow: -5}, Share: Share{Port: 80}},
	} {
		got := s.Full()
		if len(got.Countries) == 0 {
			got.Countries = nil
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A resolver around the VPN is asked over HTTPS and by its address, or the names
// would be read on the way, and its own looked up first. One given to be asked in
// the clear is asked over HTTPS all the same.
func TestDirectDNS(t *testing.T) {
	for in, want := range map[string]string{
		"8.8.8.8":                          "https://8.8.8.8/dns-query",
		" https://94.140.14.14/dns-query ": "https://94.140.14.14/dns-query",
		"https://1.1.1.1:8443/q":           "https://1.1.1.1:8443/q",
		"https://[2620:fe::fe]/dns-query":  "https://[2620:fe::fe]/dns-query",
		NetworkDNS:                         NetworkDNS,
		"https://dns.quad9.net/dns-query":  "",
		"tls://9.9.9.9":                    "",
		"udp://9.9.9.9":                    "https://9.9.9.9/dns-query",
		"tcp://9.9.9.9":                    "",
		"9.9.9.9:53":                       "https://9.9.9.9/dns-query",
		"dns.example":                      "",
		"":                                 "",
	} {
		got, err := DirectDNS(in)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

func TestCheck(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.example.com/a?b": "www.example.com",
		"*.example.com":               "example.com",
		"203.0.113.0/24":              "203.0.113.0/24",
		"full:example.com":            "full:example.com",
		"geosite:google":              "",
		"geoip:us":                    "",
		"regexp:(":                    "",
		"two words":                   "",
		"":                            "",
	} {
		got, err := Check(in)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

// The two ways to choose apps are never at work together, and an empty choice lets
// nobody out.
func TestWhichAppsAreInside(t *testing.T) {
	s := Settings{Apps: []string{"com.example.out"}, Chosen: []string{"com.example.in"}}
	if s.Inside() != nil || !reflect.DeepEqual(s.Outside(), s.Apps) {
		t.Errorf("all but some: %v %v", s.Inside(), s.Outside())
	}
	s.OnlyChosen = true
	if s.Outside() != nil || !reflect.DeepEqual(s.Inside(), s.Chosen) {
		t.Errorf("only some: %v %v", s.Inside(), s.Outside())
	}
	if s.Chosen = nil; len(s.Inside()) != 0 || len(s.Outside()) != 0 {
		t.Errorf("none chosen: %v %v", s.Inside(), s.Outside())
	}
}

func TestTheFile(t *testing.T) {
	dir := t.TempDir()
	if s, err := Load(dir); err != nil || !reflect.DeepEqual(s, Settings{}) {
		t.Errorf("without a file: %+v %v", s, err)
	}
	s := Settings{Mode: Countries, Countries: []string{"kz"}, Block: []string{"example.com"}, Apps: []string{"com.example"}, CloseLAN: true}
	if err := s.Save(dir); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(dir); err != nil || !reflect.DeepEqual(got, s) {
		t.Errorf("%+v %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(`{"mode":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(dir); err == nil || !strings.Contains(err.Error(), file) || !reflect.DeepEqual(got, Settings{}) {
		t.Errorf("damaged: %+v %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, file+".broken")); err != nil {
		t.Error("the damaged file is gone")
	}
}

func TestAFileHasEachSiteOnce(t *testing.T) {
	s := Settings{Block: []string{"example.com", "EXAMPLE.com", "example.org", "geosite:ads", "example.com"}}.Brought()
	if len(s.Block) != 2 || s.Block[0] != "example.com" || s.Block[1] != "example.org" {
		t.Error(s.Block)
	}
}
