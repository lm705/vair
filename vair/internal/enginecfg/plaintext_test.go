package enginecfg

import (
	"strings"
	"testing"
)

// From 26.9 xray refuses VLESS and Trojan without TLS to a public address. Such
// links run on sing-box; where sing-box lacks the transport they are refused
// with a reason rather than handed to an xray that will not start.
func TestPlaintextLinksRunOnSingbox(t *testing.T) {
	const plain = "vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443?security=none&type=ws&path=%2Fv&encryption=none#plain"
	cases := []struct {
		link   string
		engine string
		reason bool
	}{
		{plain, "singbox", false},
		{strings.Replace(plain, "security=none&", "", 1), "singbox", false}, // security defaults to none
		{strings.Replace(plain, "type=ws", "type=tcp", 1), "singbox", false},
		{strings.Replace(plain, "type=ws", "type=grpc", 1), "singbox", false},
		{strings.Replace(plain, "@203.0.113.7", "@plain.example.net", 1), "singbox", false},
		// xhttp is xray's alone: nothing here can run it without TLS.
		{strings.Replace(plain, "type=ws", "type=xhttp", 1), "xray", true},
		// TLS and REALITY stay on xray.
		{strings.Replace(plain, "security=none", "security=tls&sni=a.example", 1), "xray", false},
		{strings.Replace(plain, "security=none", "security=reality&pbk=AAAA&sni=a.example", 1), "xray", false},
		// A private address is allowed by xray: it stays there.
		{strings.Replace(plain, "@203.0.113.7", "@192.168.1.10", 1), "xray", false},
		{strings.Replace(plain, "@203.0.113.7", "@127.0.0.1", 1), "xray", false},
		{strings.Replace(plain, "@203.0.113.7", "@localhost", 1), "xray", false},
		{"trojan://secret@203.0.113.7:443?security=none&type=tcp#t", "singbox", false},
		{"trojan://secret@203.0.113.7:443?security=tls&sni=a.example&type=tcp#t", "xray", false},
	}
	for _, c := range cases {
		n := mustNode(t, c.link)
		if e := EngineForNode(n); e != c.engine {
			t.Errorf("%s: engine %q, want %q", c.link, e, c.engine)
		}
		if r := UnsupportedReason(n); (r != "") != c.reason {
			t.Errorf("%s: reason %q", c.link, r)
		}
	}
}

func TestPublicAddress(t *testing.T) {
	for host, want := range map[string]bool{
		"8.8.8.8": true, "10.0.0.1": false, "172.16.5.4": false, "192.168.0.1": false,
		"127.0.0.1": false, "169.254.1.1": false, "::1": false, "[fd00::1]": false,
		"2001:4860:4860::8888": true, "example.com": true, "localhost": false, "a.localhost": false,
		"": true,
	} {
		if got := publicAddress(host); got != want {
			t.Errorf("publicAddress(%q) = %v, want %v", host, got, want)
		}
	}
}
