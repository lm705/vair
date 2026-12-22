package core

import (
	"reflect"
	"strings"
	"testing"
)

// TestConfigFormRoundTrip is the correctness oracle for the serializers: a form
// serialised to a share-link URL, parsed back, and mapped to a form again must
// equal the original. It exercises the exact add/edit cycle (form → url → parse
// → form) for every protocol.
func TestConfigFormRoundTrip(t *testing.T) {
	cases := []ConfigForm{
		{
			Protocol: "vless", Name: "🇩🇪 FRA-01", Address: "example.com", Port: 443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Network: "ws", Security: "reality",
			Path: "/ws", HostHeader: "cdn.example.com", SNI: "www.microsoft.com",
			Fingerprint: "chrome", Flow: "xtls-rprx-vision", PublicKey: "xJ7kQm4",
			ShortID: "6ba85179", AllowInsecure: false,
		},
		{
			Protocol: "vless", Name: "grpc-node", Address: "1.2.3.4", Port: 8443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Network: "grpc", Security: "tls",
			ServiceName: "gsvc", SNI: "a.example.com", ALPN: "h2", AllowInsecure: true,
		},
		{
			Protocol: "trojan", Name: "trojan-node", Address: "tr.example.com", Port: 443,
			Password: "p@ss-word_123", Network: "tcp", Security: "tls", SNI: "tr.example.com",
			ALPN: "h2,http/1.1", Fingerprint: "firefox",
		},
		{
			Protocol: "vmess", Name: "vmess-ws", Address: "vm.example.com", Port: 443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Network: "ws", Security: "tls",
			Path: "/vmess", HostHeader: "vm.example.com", SNI: "vm.example.com",
			AlterID: 0, Encryption: "auto", Fingerprint: "chrome",
		},
		{
			Protocol: "ss", Name: "ss-node", Address: "ss.example.com", Port: 8388,
			Method: "2022-blake3-aes-256-gcm", Password: "c29tZS1zZWNyZXQta2V5LWhlcmU=",
		},
		{
			Protocol: "hysteria2", Name: "hy2-node", Address: "hy.example.com", Port: 443,
			Password: "auth-secret", SNI: "hy.example.com", ObfsType: "salamander",
			ObfsPassword: "obfs-pw", AllowInsecure: true,
		},
		{
			Protocol: "tuic", Name: "tuic-node", Address: "tu.example.com", Port: 443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Password: "tuic-pw",
			SNI: "tu.example.com", ALPN: "h3", CongestionControl: "bbr", UDPRelayMode: "native",
		},
		// What xray 26 reads from a link, each with a box of its own now.
		{
			Protocol: "vless", Name: "xhttp-all", Address: "1.2.3.4", Port: 443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Network: "xhttp", Security: "tls",
			Path: "/xh", GRPCMode: "packet-up", SNI: "a.example.com",
			XHTTPExtra: `{"xPaddingBytes":"100-1000"}`, FinalMask: `{"udp":[{"type":"noise"}]}`,
			ECH: "AAAA", VerifyCertName: "b.example.com", PinnedCert: strings.Repeat("ab", 32),
			VLESSEncryption: "mlkem768x25519plus.native.0rtt.KEY", Flow: "xtls-rprx-vision-udp443",
		},
		{
			Protocol: "vless", Name: "reality-pqv", Address: "1.2.3.4", Port: 443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Network: "tcp", Security: "reality",
			SNI: "www.microsoft.com", PublicKey: "xJ7kQm4", ShortID: "ab", MLDSA65Verify: "PQKEY",
		},
		{
			Protocol: "vless", Name: "kcp-dns", Address: "10.0.0.1", Port: 443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Network: "kcp", Security: "none",
			HeaderTypeKCP: "dns", HostHeader: "example.com", Seed: "s33d",
		},
		{
			Protocol: "vless", Name: "quic", Address: "1.2.3.4", Port: 443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Network: "quic", Security: "tls", SNI: "a.example.com",
		},
		{
			Protocol: "trojan", Name: "trojan-grpc-authority", Address: "1.2.3.4", Port: 443,
			Password: "pw", Network: "grpc", Security: "tls", ServiceName: "g", GRPCMode: "multi", Authority: "a.example.com",
		},
		{
			Protocol: "trojan", Name: "trojan-tcp-http", Address: "1.2.3.4", Port: 80,
			Password: "pw", Network: "tcp", Security: "none", HeaderTypeKCP: "http", Path: "/x", HostHeader: "a.com",
		},
		{
			Protocol: "vmess", Name: "vmess-kcp", Address: "1.2.3.4", Port: 443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Network: "kcp", Security: "none",
			Encryption: "auto", HeaderTypeKCP: "srtp", Seed: "seed",
		},
		{
			Protocol: "vmess", Name: "vmess-grpc", Address: "1.2.3.4", Port: 443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Network: "grpc", Security: "tls",
			Encryption: "auto", ServiceName: "svc", GRPCMode: "multi", Authority: "a.example.com",
			SNI: "a.example.com", AllowInsecure: true, PinnedCert: strings.Repeat("cd", 32), VerifyCertName: "b.example.com",
		},
		{
			Protocol: "vmess", Name: "vmess-xhttp", Address: "1.2.3.4", Port: 443,
			UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f", Network: "xhttp", Security: "tls",
			Encryption: "auto", GRPCMode: "stream-one", Path: "/x", HostHeader: "h.example.com",
		},
		{
			Protocol: "ss", Name: "ss-legacy", Address: "ss.example.com", Port: 8388,
			Method: "aes-256-cfb", Password: "pw",
		},
	}

	for _, in := range cases {
		t.Run(in.Protocol+"/"+in.Name, func(t *testing.T) {
			u, err := formToURL(in)
			if err != nil {
				t.Fatalf("formToURL: %v", err)
			}
			n, err := parseNode(u)
			if err != nil {
				t.Fatalf("parseNode(%q): %v", u, err)
			}
			got := configToForm(n)
			if !reflect.DeepEqual(in, got) {
				t.Fatalf("round-trip mismatch for %s\n  url:  %s\n  want: %+v\n  got:  %+v", in.Protocol, u, in, got)
			}
		})
	}
}

// TestFormToURLValidation checks the required-field guards.
func TestFormToURLValidation(t *testing.T) {
	if _, err := formToURL(ConfigForm{Protocol: "vless", Address: "", Port: 443}); err == nil {
		t.Fatal("expected error for empty address")
	}
	if _, err := formToURL(ConfigForm{Protocol: "vless", Address: "x", Port: 0, UUID: "u"}); err == nil {
		t.Fatal("expected error for bad port")
	}
	if _, err := formToURL(ConfigForm{Protocol: "vless", Address: "x", Port: 443, UUID: ""}); err == nil {
		t.Fatal("expected error for empty uuid")
	}
	if _, err := formToURL(ConfigForm{Protocol: "nope", Address: "x", Port: 443}); err == nil {
		t.Fatal("expected error for unknown protocol")
	}
	// The two JSON boxes take an object, as xray does; the reason is the form's
	// own words, which the window translates.
	for _, f := range []ConfigForm{
		{Protocol: "vless", Address: "x", Port: 443, UUID: "u", Network: "xhttp", XHTTPExtra: "not json"},
		{Protocol: "trojan", Address: "x", Port: 443, Password: "p", FinalMask: "[1]"},
	} {
		_, err := formToURL(f)
		if err == nil || !strings.HasSuffix(err.Error(), ": expected a JSON object") {
			t.Errorf("%+v: err = %v, want the JSON-object refusal", f, err)
		}
	}
}

// What the form writes is what the engines read: a form with the new boxes
// filled in builds a link whose node carries them through to the builders.
func TestConfigFormNewBoxesReachTheNode(t *testing.T) {
	u, err := formToURL(ConfigForm{
		Protocol: "vless", Address: "1.2.3.4", Port: 443, UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f",
		Network: "grpc", ServiceName: "g", Authority: "a.example.com", Security: "tls", SNI: "a.example.com",
		ECH: "AAAA", VerifyCertName: "b.example.com", VLESSEncryption: "mlkem768x25519plus.native.0rtt.K",
		FinalMask: `{"udp":[{"type":"noise"}]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	p := mustNode(t, u).Vless
	if p.Authority != "a.example.com" || p.ECH != "AAAA" || p.VerifyCertName != "b.example.com" || !p.hasVlessEncryption() || jsonObject(p.FinalMask) == nil {
		t.Fatalf("%s\n  parsed: %+v", u, p.StreamParams)
	}
	// A vmess link keeps mKCP's disguise in "type" and its seed in "path".
	u, err = formToURL(ConfigForm{
		Protocol: "vmess", Address: "1.2.3.4", Port: 443, UUID: "b831e9b6-1f2a-4c3d-8e5f-0a1b2c3d4e5f",
		Network: "kcp", Security: "none", Encryption: "auto", HeaderTypeKCP: "wechat-video", Seed: "s33d",
	})
	if err != nil {
		t.Fatal(err)
	}
	if v := mustNode(t, u).Vmess; v.HeaderType != "wechat-video" || v.Seed != "s33d" {
		t.Fatalf("vmess kcp: %+v", v.StreamParams)
	}
}

// Opening a configuration in the form and saving it changes nothing about how
// it connects: the link written back is the same configuration (dedupKey —
// the identity with every field that changes the connection in it).
func TestEditingAConfigKeepsIt(t *testing.T) {
	links := e26Links("") // no xray here: the list without the generated pqv key
	links = append(links,
		"vless://"+e26UUID+"@1.2.3.4:443?type=tcp&security=reality&pbk=k&sid=ab&sni=a.com&pqv=PQ#pqv",
		"vless://"+e26UUID+"@1.2.3.4:443?type=grpc&security=tls&serviceName=g&authority=a.com&vcn=b.com&ech=AAAA#grpc-all",
	)
	for _, raw := range links {
		n := mustNode(t, raw)
		if n.Kind == KindHysteria2 || n.Kind == KindTUIC {
			continue // their identity is not the stream's; covered by the round trip above
		}
		u, err := formToURL(configToForm(n))
		if err != nil {
			t.Errorf("%s: %v", n.Name, err)
			continue
		}
		if dedupKey(u) != dedupKey(raw) {
			t.Errorf("%s: the edit changed the configuration\n  was: %s\n  now: %s", n.Name, raw, u)
		}
	}
}
