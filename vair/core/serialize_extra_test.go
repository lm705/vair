package core

import "strings"

import "testing"

// Opening a config in the form and saving it must not lose the parts the form
// has no box for. Each of these was measured going missing.
func TestEditKeepsWhatTheFormCannotShow(t *testing.T) {
	for _, tc := range []struct{ raw, keep string }{
		{"ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dbing.com#n", "plugin=obfs-local"},
		{"vless://u@example.com:443?security=reality&pbk=K&sid=ab&spx=%2Fs&type=tcp#n", "spx=%2Fs"},
		{"hysteria2://pw@example.com:443?sni=a.example&pinSHA256=aa%3Abb#n", "pinSHA256=aa%3Abb"},
		{"vless://u@example.com:443?type=grpc&serviceName=svc&mode=multi&security=tls#n", "mode=multi"},
		{"hysteria2://pw@example.com:443?sni=a.example&mport=443-450#n", "mport=443-450"},
		{"trojan://pw@example.com:443?security=tls&sni=a.example&fake=1#n", "fake=1"},
		{"tuic://u:p@example.com:443?sni=a.example&heartbeat=10s#n", "heartbeat=10s"},
	} {
		n, err := parseNode(tc.raw)
		if err != nil {
			t.Errorf("%.40q: parse: %v", tc.raw, err)
			continue
		}
		out, err := formToURL(configToForm(n))
		if err != nil {
			t.Errorf("%.40q: serialize: %v", tc.raw, err)
			continue
		}
		if !strings.Contains(out, tc.keep) {
			t.Errorf("editing dropped %s\n  in : %s\n  out: %s", tc.keep, tc.raw, out)
		}
	}
}

// What the form DOES own still wins: an edited field must not be overruled by
// the value the link arrived with.
func TestEditedFieldsBeatTheOriginal(t *testing.T) {
	n, err := parseNode("vless://u@example.com:443?type=ws&security=tls&sni=old.example&spx=%2Fs#n")
	if err != nil {
		t.Fatal(err)
	}
	f := configToForm(n)
	f.SNI = "new.example"
	out, err := formToURL(f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "sni=new.example") {
		t.Errorf("the edited SNI did not survive: %s", out)
	}
	if strings.Contains(out, "old.example") {
		t.Errorf("the original SNI came back: %s", out)
	}
	if !strings.Contains(out, "spx=%2Fs") {
		t.Errorf("the untouched parameter was dropped: %s", out)
	}
}

// An address that cannot be one is refused when the config is BUILT, which is
// the same moment for adding and for editing. Adding used to accept anything
// and fail later somewhere less helpful.
func TestBadAddressesAreRefused(t *testing.T) {
	base := ConfigForm{Protocol: "http", Port: 8080, UUID: "u", Password: "p"}
	for _, tc := range []struct{ addr, why string }{
		{"1.2.3", "half an IP address"},
		{"http://example.com", "a whole URL"},
		{"example.com/path", "a path"},
		{"exa mple.com", "a space"},
		{"example..com", "an empty label"},
	} {
		f := base
		f.Address = tc.addr
		if _, err := formToURL(f); err == nil {
			t.Errorf("%q (%s) was accepted", tc.addr, tc.why)
		}
	}
	for _, ok := range []string{"example.com", "1.2.3.4", "::1", "server1", "my_host.example"} {
		f := base
		f.Address = ok
		if _, err := formToURL(f); err != nil {
			t.Errorf("%q was refused: %v", ok, err)
		}
	}
}

// An http proxy has to survive the round trip the edit flow puts it through.
// It could not: both add and edit ran the built URL back through the list
// scanner, which ignores http:// on purpose, so the config was rejected however
// correct it was — and the message blamed the address.
func TestHTTPProxyEditRoundTrip(t *testing.T) {
	raw := "http://u:p@proxy.example:3128#work"
	n, err := parseNode(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	f := configToForm(n)
	f.Address = "proxy2.example"
	out, err := formToURL(f)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	back, err := parseNode(out)
	if err != nil {
		t.Fatalf("the edited config did not validate: %v", err)
	}
	if back.Host != "proxy2.example" || back.Proxy == nil || back.Proxy.User != "u" {
		t.Errorf("edit lost something: %s", out)
	}
}
