package server

import (
	"errors"
	"testing"
)

const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"

func TestTheServersNameStaysForTLS(t *testing.T) {
	var asked []string
	lookup := func(name string) (string, error) {
		asked = append(asked, name)
		return "203.0.113.5", nil
	}
	for _, c := range []struct{ raw, sni, host string }{
		{"vless://" + uuid + "@vpn.example.com:443?security=tls&type=ws&path=%2F#a", "vpn.example.com", "vpn.example.com"},
		{"vless://" + uuid + "@vpn.example.com:443?security=tls&sni=cdn.example.com&type=ws#a", "cdn.example.com", "cdn.example.com"},
		{"trojan://secret@vpn.example.com:443#a", "vpn.example.com", ""},
	} {
		asked = nil
		n, err := Parse(c.raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := resolveWith(n, "", lookup); err != nil {
			t.Fatal(err)
		}
		if n.Host != "203.0.113.5" || n.Stream().SNI != c.sni || n.Stream().Host2 != c.host || len(asked) != 1 || asked[0] != "vpn.example.com" {
			t.Errorf("%s: host %q sni %q header %q asked %v", c.raw, n.Host, n.Stream().SNI, n.Stream().Host2, asked)
		}
	}
	n, _ := Parse("ss://YWVzLTI1Ni1nY206c2VjcmV0@203.0.113.5:8388#a")
	if err := resolveWith(n, "", func(string) (string, error) { return "", errors.New("must not be asked") }); err == nil {
		t.Error("the lookup was not consulted for the address") // Resolve answers addresses itself
	}
}

func TestECHKeysAreNotAskedInTheClear(t *testing.T) {
	const private = "https://9.9.9.9/dns-query"
	for in, want := range map[string]string{
		"AEX+DQBB":                              "AEX+DQBB",
		"example.com+udp://1.1.1.1":             "example.com+" + private,
		"example.com+https://dns.example/q":     "example.com+" + private,
		"example.com+https://1.1.1.1/dns-query": "example.com+https://1.1.1.1/dns-query",
	} {
		if got := privateECH(in, private); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestAPageIsNotAServer(t *testing.T) {
	if n, err := Parse("hysteria2://secret@203.0.113.5:443?sni=example.com#a"); err != nil || n.Name != "a" {
		t.Error(err)
	}
	if _, err := Parse("https://example.com"); err == nil {
		t.Error("a web page is not a server")
	}
}

func TestEncrypts(t *testing.T) {
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	for raw, want := range map[string]bool{
		"vless://" + id + "@192.168.1.5:443?security=none&type=tcp#a":               false,
		"vless://" + id + "@203.0.113.5:443?security=tls&sni=example.com&type=ws#a": true,
		"trojan://p@203.0.113.5:443?sni=example.com#a":                              true,
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@203.0.113.5:8388#a":                          true,
		"socks5://203.0.113.5:1080#a":                                               false,
		"hysteria2://secret@203.0.113.5:443?sni=example.com#a":                      true,
	} {
		n, err := Parse(raw)
		if err != nil {
			t.Errorf("%s: %v", raw, err)
			continue
		}
		if Encrypts(n) != want {
			t.Errorf("%s: %v", raw, !want)
		}
	}
}
