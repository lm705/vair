package link

import (
	"strings"
	"testing"
)

// What a Hysteria2 link asks for to protect the connection is read, shown in
// the form, written back and part of what makes two links two servers.
func TestHysteria2PinAndECH(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	const ech = "AAT+Db7v"
	raw := "hysteria2://pw@h.example.com:443?ech=AAT%2BDb7v&pinSHA256=" + strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	p, err := parseHysteria2(raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.PinSHA256 != pin {
		t.Errorf("pin %q", p.PinSHA256)
	}
	// base64's plus, written unescaped, arrives as a space from other readers.
	if q, _ := parseHysteria2("hysteria2://pw@h.example.com:443?ech=" + ech); p.ECH != ech || q == nil || q.ECH != ech {
		t.Errorf("ECH %q", p.ECH)
	}
	n, _ := ParseNode(raw)
	f := ConfigToForm(n)
	if f.PinSHA256 != pin || f.ECH != ech {
		t.Errorf("form: pin %q, ECH %q", f.PinSHA256, f.ECH)
	}
	out, err := FormToURL(f)
	if err != nil {
		t.Fatal(err)
	}
	if DedupKey(out) != DedupKey(raw) {
		t.Errorf("written back as another server: %s", out)
	}
	for _, other := range []string{"hysteria2://pw@h.example.com:443?pinSHA256=" + pin, "hysteria2://pw@h.example.com:443?ech=" + ech} {
		if DedupKey(other) == DedupKey(raw) || DedupKey(other) == DedupKey("hysteria2://pw@h.example.com:443") {
			t.Errorf("%s is taken for another link", other)
		}
	}
	for _, bad := range []ConfigForm{{PinSHA256: "chrome"}, {ECH: "example.com+https://192.0.2.1/dns-query"}, {ECH: "AAAA"}} {
		bad.Protocol, bad.Address, bad.Port, bad.Password = "hysteria2", "h.example.com", 443, "pw"
		if u, err := FormToURL(bad); err == nil {
			t.Errorf("the form accepted %q %q: %s", bad.PinSHA256, bad.ECH, u)
		}
	}
}

// The same two in a Clash document.
func TestClashHysteria2PinAndECH(t *testing.T) {
	links, ok := ClashConfigsInText("proxies:\n  - {name: h, type: hysteria2, server: h.example.com, port: 443, password: pw, fingerprint: '" +
		strings.Repeat("AB:", 31) + "AB', ech-opts: {enable: true, config: AAT+Db7v}}\n")
	if !ok || len(links) != 1 {
		t.Fatalf("read %v", links)
	}
	n, err := ParseNode(links[0])
	if err != nil {
		t.Fatal(err)
	}
	if p := n.Hysteria2; p.PinSHA256 != strings.Repeat("ab", 32) || p.ECH != "AAT+Db7v" {
		t.Errorf("clash hysteria2: %+v", p)
	}
}
