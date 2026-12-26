package exclude

import "testing"

// Type, Transport and Security match whole values: "ss" hid VLESS and VMess.
func TestShortCodesAreMatchedWhole(t *testing.T) {
	for _, c := range []struct {
		kind, network, security string
		rule                    string
		hides                   bool
	}{
		{"vless", "tcp", "none", "type:ss", false},
		{"vmess", "ws", "tls", "type:ss", false},
		{"ss", "tcp", "none", "type:ss", true},
		{"ss", "tcp", "2022-blake3-aes-256-gcm", "type:ss", false},
		{"ss", "tcp", "2022-blake3-aes-256-gcm", "type:ss2022", true},
		{"vless", "httpupgrade", "tls", "transport:http", false},
		{"vless", "http", "tls", "transport:http", true},
		{"vless", "raw", "tls", "transport:tcp", true},
		{"vless", "tcp", "reality", "security:tls", false},
		{"vless", "tcp", "TLS", "security:tls", true},
	} {
		if got := Hides("Some node", c.kind, "example.com", c.network, c.security, []string{c.rule}); got != c.hides {
			t.Errorf("%s on %s/%s/%s: hides %v, want %v", c.rule, c.kind, c.network, c.security, got, c.hides)
		}
	}
}

// Name and Host match a part of the text, and a rule of no column is about the name.
func TestNamesAndHostsAreMatchedInPart(t *testing.T) {
	for rule, hides := range map[string]bool{
		"name:GERM": true, "germ": true, "name: 1 ": true, "host:example": true, "name:example": false,
		"at 12:30": true, "name:12:30": true, "name:": false, " ": false,
	} {
		if got := Hides("Germany 1 at 12:30", "vless", "de.example.com", "tcp", "none", []string{rule}); got != hides {
			t.Errorf("%q: hides %v, want %v", rule, got, hides)
		}
	}
	if Hides("x", "vless", "de.example.com", "tcp", "none", nil) {
		t.Error("no rules hide something")
	}
}
