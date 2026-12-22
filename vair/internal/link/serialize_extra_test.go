package link

import (
	"strings"
	"testing"
)

// Opening a config in the form and saving it must not lose the parts the form
// has no box for. Each of these was measured going missing.
func TestEditKeepsWhatTheFormCannotShow(t *testing.T) {
	for _, tc := range []struct{ raw, keep string }{
		{"ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dbing.com#n", "plugin=obfs-local"},
		{"vless://u@example.com:443?security=reality&pbk=K&sid=ab&spx=%2Fs&type=tcp#n", "spx=%2Fs"},
		{"hysteria2://pw@example.com:443?sni=a.example&pinSHA256=" + strings.Repeat("ab", 32) + "#n", "pinSHA256=" + strings.Repeat("ab", 32)},
		{"vless://u@example.com:443?type=grpc&serviceName=svc&mode=multi&security=tls#n", "mode=multi"},
		{"hysteria2://pw@example.com:443?sni=a.example&mport=443-450#n", "mport=443-450"},
		{"trojan://pw@example.com:443?security=tls&sni=a.example&fake=1#n", "fake=1"},
		{"tuic://u:p@example.com:443?sni=a.example&heartbeat=10s#n", "heartbeat=10s"},
	} {
		n, err := ParseNode(tc.raw)
		if err != nil {
			t.Errorf("%.40q: parse: %v", tc.raw, err)
			continue
		}
		out, err := FormToURL(ConfigToForm(n))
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
	n, err := ParseNode("vless://u@example.com:443?type=ws&security=tls&sni=old.example&spx=%2Fs#n")
	if err != nil {
		t.Fatal(err)
	}
	f := ConfigToForm(n)
	f.SNI = "new.example"
	out, err := FormToURL(f)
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
		if _, err := FormToURL(f); err == nil {
			t.Errorf("%q (%s) was accepted", tc.addr, tc.why)
		}
	}
	for _, ok := range []string{"example.com", "1.2.3.4", "::1", "server1", "my_host.example"} {
		f := base
		f.Address = ok
		if _, err := FormToURL(f); err != nil {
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
	n, err := ParseNode(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	f := ConfigToForm(n)
	f.Address = "proxy2.example"
	out, err := FormToURL(f)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	back, err := ParseNode(out)
	if err != nil {
		t.Fatalf("the edited config did not validate: %v", err)
	}
	if back.Host != "proxy2.example" || back.Proxy == nil || back.Proxy.User != "u" {
		t.Errorf("edit lost something: %s", out)
	}
}

// "Allow insecure" cleared in the form is cleared in the link, however the link
// spelled it. The spellings the form does not write itself used to be carried
// over as something unknown, and the server's certificate stayed unchecked.
func TestUntickedInsecureIsGone(t *testing.T) {
	const u = "11111111-2222-4333-8444-555555555555"
	for _, raw := range []string{
		"hysteria2://pw@h.example.com:443?insecure=1",
		"hysteria2://pw@h.example.com:443?allowInsecure=1&foo=bar",
		"hysteria2://pw@h.example.com:443?insecure=1&allowInsecure=true",
		"tuic://" + u + ":pw@h.example.com:443?allow_insecure=1",
		"tuic://" + u + ":pw@h.example.com:443?insecure=1",
		"tuic://" + u + ":pw@h.example.com:443?allowInsecure=1",
		"anytls://pw@h.example.com:443?insecure=1",
		"anytls://pw@h.example.com:443?allowInsecure=1",
		"hysteria://h.example.com:443?auth=a&insecure=1&upmbps=10&downmbps=20",
		"vless://" + u + "@h.example.com:443?security=tls&allowInsecure=1",
		"trojan://pw@h.example.com:443?allowInsecure=1",
	} {
		n, err := ParseNode(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		f := ConfigToForm(n)
		if !f.AllowInsecure {
			t.Errorf("%s: the form does not show Allow insecure", raw)
			continue
		}
		f.AllowInsecure = false
		out, err := FormToURL(f)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		n, err = ParseNode(out)
		if err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		if ConfigToForm(n).AllowInsecure {
			t.Errorf("%s → %s: still insecure", raw, out)
		}
		if strings.Contains(raw, "foo=bar") && !strings.Contains(out, "foo=bar") {
			t.Errorf("%s → %s: a parameter the form does not know is lost", raw, out)
		}
	}
}

// Every spelling a parser reads is the form's: an edited value is the one in
// the link, with no older copy beside it that would win at the next reading.
func TestEditedValueHasNoOlderCopy(t *testing.T) {
	const u = "11111111-2222-4333-8444-555555555555"
	for _, c := range []struct {
		raw  string
		edit func(*ConfigForm)
		got  func(ConfigForm) string
		want string
	}{
		{"hysteria2://pw@h.example.com:443?obfs=salamander&obfsParam=old1", func(f *ConfigForm) { f.ObfsPassword = "new" }, func(f ConfigForm) string { return f.ObfsPassword }, "new"},
		{"hysteria2://pw@h.example.com:443?ports=1000-2000", func(f *ConfigForm) { f.PortHopping = "" }, func(f ConfigForm) string { return f.PortHopping }, ""},
		{"anytls://pw@h.example.com:443?peer=old.example.com", func(f *ConfigForm) { f.SNI = "" }, func(f ConfigForm) string { return f.SNI }, ""},
		{"trojan://pw@h.example.com:443?peer=old.example.com", func(f *ConfigForm) {}, func(f ConfigForm) string { return f.SNI }, "old.example.com"},
		{"trojan://pw@h.example.com:443?peer=old.example.com", func(f *ConfigForm) { f.SNI = "" }, func(f ConfigForm) string { return f.SNI }, ""},
		{"vless://" + u + "@h.example.com:443?security=tls&peer=old.example.com", func(f *ConfigForm) { f.SNI = "new.example.com" }, func(f ConfigForm) string { return f.SNI }, "new.example.com"},
	} {
		n, err := ParseNode(c.raw)
		if err != nil {
			t.Fatalf("%s: %v", c.raw, err)
		}
		f := ConfigToForm(n)
		c.edit(&f)
		out, err := FormToURL(f)
		if err != nil {
			t.Fatalf("%s: %v", c.raw, err)
		}
		if n, err = ParseNode(out); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		if got := c.got(ConfigToForm(n)); got != c.want {
			t.Errorf("%s → %s: %q, want %q", c.raw, out, got, c.want)
		}
	}
}
