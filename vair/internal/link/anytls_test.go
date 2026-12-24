package link

import (
	"reflect"
	"testing"
)

func TestAnyTLSDedupAndForm(t *testing.T) {
	a := "anytls://pw@Example.com:443/?sni=a.example.com&insecure=1#one"
	if DedupKey(a) != DedupKey("anytls://pw@example.com/?insecure=1&sni=A.example.com#two") {
		t.Error("the same server written two ways is two configs")
	}
	if DedupKey(a) == DedupKey("anytls://PW@example.com:443/?sni=a.example.com&insecure=1") {
		t.Error("the password is case-sensitive")
	}
	in := ConfigForm{Protocol: "anytls", Name: "at", Address: "example.com", Port: 8443, Password: "pw",
		SNI: "a.example.com", ALPN: "h2", Fingerprint: "firefox", AllowInsecure: true}
	u, err := FormToURL(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := ConfigToForm(mustNode(t, u)); !reflect.DeepEqual(in, got) {
		t.Errorf("form round trip\n  url:  %s\n  want: %+v\n  got:  %+v", u, in, got)
	}
	links, ok := ClashConfigsInText("proxies:\n  - {name: at, type: anytls, server: 1.2.3.4, port: 443, password: pw, sni: a.example.com, skip-cert-verify: true, client-fingerprint: chrome, alpn: [h2], idle-session-timeout: 30}\n")
	if !ok || len(links) != 1 {
		t.Fatalf("clash: %v %v", links, ok)
	}
	if p := mustNode(t, links[0]).AnyTLS; p.Password != "pw" || p.SNI != "a.example.com" || !p.Insecure || p.Fingerprint != "chrome" || p.ALPN != "h2" {
		t.Errorf("clash anytls: %+v", p)
	}
}
