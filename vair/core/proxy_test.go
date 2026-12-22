package core

import "testing"

// The four spellings these links arrive in, and what each has to survive a
// round trip through the form.
func TestProxyLinksParseAndRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		raw           string
		kind          NodeKind
		user, pass    string
		host          string
		port          int
		tls, insecure bool
	}{
		{raw: "socks://user:p%40ss@10.0.0.1:1080#home", kind: KindSOCKS, user: "user", pass: "p@ss", host: "10.0.0.1", port: 1080},
		{raw: "socks5://1.2.3.4:1080", kind: KindSOCKS, host: "1.2.3.4", port: 1080},
		// The base64 spelling: base64 of "user:pass" in the userinfo.
		{raw: "socks://dXNlcjpwYXNz@example.com:1080#b64", kind: KindSOCKS, user: "user", pass: "pass", host: "example.com", port: 1080},
		{raw: "http://u:p@proxy.example:3128#work", kind: KindHTTP, user: "u", pass: "p", host: "proxy.example", port: 3128},
		{raw: "https://u:p@proxy.example:443#tls", kind: KindHTTP, user: "u", pass: "p", host: "proxy.example", port: 443, tls: true},
		{raw: "socks://1.2.3.4:1080?security=tls&sni=a.example&allowInsecure=1", kind: KindSOCKS, host: "1.2.3.4", port: 1080, tls: true, insecure: true},
	} {
		n, err := parseNode(tc.raw)
		if err != nil {
			t.Errorf("%s: %v", tc.raw, err)
			continue
		}
		if n.Kind != tc.kind || n.Host != tc.host || n.Port != tc.port {
			t.Errorf("%s: got %s %s:%d", tc.raw, n.Kind, n.Host, n.Port)
		}
		p := n.Proxy
		if p == nil {
			t.Errorf("%s: no proxy params", tc.raw)
			continue
		}
		if p.User != tc.user || p.Password != tc.pass {
			t.Errorf("%s: credentials = %q/%q, want %q/%q", tc.raw, p.User, p.Password, tc.user, tc.pass)
		}
		if p.TLS != tc.tls || p.AllowInsecure != tc.insecure {
			t.Errorf("%s: tls=%v insecure=%v", tc.raw, p.TLS, p.AllowInsecure)
		}
		// Form round trip: what goes in must come out the same server.
		out, err := formToURL(configToForm(n))
		if err != nil {
			t.Errorf("%s: serialize: %v", tc.raw, err)
			continue
		}
		back, err := parseNode(out)
		if err != nil {
			t.Errorf("%s: reparse %q: %v", tc.raw, out, err)
			continue
		}
		if back.Host != n.Host || back.Port != n.Port || back.Kind != n.Kind ||
			back.Proxy.User != p.User || back.Proxy.Password != p.Password || back.Proxy.TLS != p.TLS {
			t.Errorf("%s: round trip changed it: %s", tc.raw, out)
		}
	}
}

// Both engines have to be able to dial one.
func TestProxyOutboundsAreBuilt(t *testing.T) {
	n, err := parseNode("socks://u:p@1.2.3.4:1080#x")
	if err != nil {
		t.Fatal(err)
	}
	x := xrayOutboundForNode(n)
	if x == nil || x["protocol"] != "socks" {
		t.Errorf("xray outbound = %#v", x)
	}
	sb := singboxOutboundForNode(n)
	if sb == nil || sb["type"] != "socks" || sb["username"] != "u" {
		t.Errorf("sing-box outbound = %#v", sb)
	}
}

// A WireGuard configuration built by hand has to come back as the same tunnel.
func TestWireGuardFormRoundTrip(t *testing.T) {
	f := ConfigForm{
		Protocol: "wireguard", Name: "wg-1", Address: "engage.cloudflareclient.com", Port: 2408,
		UUID:          "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		Addresses:     "172.16.0.2/32",
		Reserved:      "1,2,3",
		MTU:           1280,
	}
	raw, err := formToURL(f)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	n, err := parseNode(raw)
	if err != nil {
		t.Fatalf("reparse %q: %v", raw, err)
	}
	p := n.WireGuard
	if p == nil {
		t.Fatal("not a wireguard node")
	}
	if p.PrivateKey != f.UUID {
		t.Errorf("private key = %q", p.PrivateKey)
	}
	if p.PublicKey != f.PeerPublicKey {
		t.Errorf("peer key = %q", p.PublicKey)
	}
	if len(p.Addresses) != 1 || p.Addresses[0] != "172.16.0.2/32" {
		t.Errorf("addresses = %v", p.Addresses)
	}
	if p.MTU != 1280 {
		t.Errorf("mtu = %d", p.MTU)
	}
	if len(p.Reserved) != 3 || p.Reserved[0] != 1 || p.Reserved[2] != 3 {
		t.Errorf("reserved = %v", p.Reserved)
	}
	// And back out through the form again, unchanged.
	again, err := formToURL(configToForm(n))
	if err != nil {
		t.Fatalf("second serialize: %v", err)
	}
	if n2, err := parseNode(again); err != nil || n2.WireGuard == nil || n2.WireGuard.PublicKey != p.PublicKey {
		t.Errorf("second round trip changed it: %s", again)
	}
}
