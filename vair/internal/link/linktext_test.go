package link

import (
	"encoding/base64"
	"testing"
)

// The name of a link: where it starts, whatever is in it and in front of it.
func TestNamesAreReadWhole(t *testing.T) {
	const ss = "ss://YWVzLTEyOC1nY206cGFzcw@example.com:443"
	for _, c := range []struct{ raw, name string }{
		{"vless://" + uuid + "@example.com:443?type=tcp#DE #1", "DE #1"},
		{ss + "#DE #1", "DE #1"},
		{ss + "#fast @channel #2", "fast @channel #2"},
		{"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pass@example.com:443")) + "#a@b:1#2", "a@b:1#2"},
		{"trojan://pw@example.com:443#Is it fast?", "Is it fast?"},
		{"trojan://pw@example.com:443?type=ws&path=/a@b:1#n#2", "n#2"},
		{"trojan://pw@example.com#no port", "no port"},
		{"hysteria2://pw@example.com:443#100%zz", "100%zz"},
		{"tuic://" + uuid + ":pw@example.com:443#100%zz", "100%zz"},
		{"socks://192.0.2.1:1080#@channel #2", "@channel #2"},
		{"wireguard://" + wgPriv + "@example.com:51820?publickey=" + wgPub + "&address=10.0.0.2#My+server", "My server"},
		{"vless://" + uuid + "@example.com:443#a%20+%20b", "a + b"},
		{"vless://" + uuid + "@example.com:443#a + b", "a + b"},
	} {
		if n := mustNode(t, c.raw); n.Name != c.name {
			t.Errorf("%s: name %q, want %q", c.raw, n.Name, c.name)
		}
	}
}

// A rename replaces the whole name, and is read back as it was written.
func TestRenameKeepsTheServerAndTheName(t *testing.T) {
	for _, raw := range []string{
		"vless://" + uuid + "@example.com:443?type=tcp#DE #1",
		"trojan://8r<[9'l6hAO#8ZQi@example.com:443?type=ws#DE #1",
		"trojan://a#b@example.com:443#x@y",
		"ss://aes-128-gcm:p#w@example.com:443#x#y",
		"ss://YWVzLTEyOC1nY206cGFzcw@example.com:443#x#y",
		"socks://user:p#w@example.com:1080#x",
		"hy2://pw@example.com:443",
		"tuic://" + uuid + ":pw@example.com:443#x",
		"vmess://" + uuid + "@example.com:443?type=tcp#x#y",
	} {
		was := mustNode(t, raw)
		for _, name := range []string{"A+B", "DE #2", "50% off?", "My server", "a@b:1", "Нидерланды 🇳🇱"} {
			out := SetNodeName(raw, name)
			n := mustNode(t, out)
			if n.Name != name {
				t.Errorf("%s renamed to %q reads %q (%s)", raw, name, n.Name, out)
			}
			if DedupKey(out) != DedupKey(raw) || n.Host != was.Host {
				t.Errorf("%s renamed to %q is another server: %s", raw, name, out)
			}
			if NodeBody(out) != NodeBody(raw) || NodeBody(NodeBody(raw)) != NodeBody(raw) {
				t.Errorf("%s: the body changed with the name", raw)
			}
		}
	}
}

// What the form writes is what the parser reads, for the characters that mean
// something in a link.
func TestFormKeepsPasswordsAndNames(t *testing.T) {
	for _, proto := range []string{"trojan", "ss", "hysteria2", "tuic", "anytls", "hysteria", "socks", "http"} {
		for _, pw := range []string{"a#b", "a?b", "a@b", "a+b", "a b", "100%41", "a:b", "a/b", "[a]<b>'"} {
			f := ConfigForm{Protocol: proto, Name: "A+B #1", Address: "example.com", Port: 8443,
				UUID: uuid, Password: pw, Method: "aes-128-gcm", Security: "tls", SNI: "a.example"}
			raw, err := FormToURL(f)
			if err != nil {
				t.Fatalf("%s %q: %v", proto, pw, err)
			}
			got := ConfigToForm(mustNode(t, raw))
			if got.Password != pw || got.Name != f.Name || got.Address != f.Address || got.Port != f.Port {
				t.Errorf("%s %q: came back as %q %q %s:%d (%s)", proto, pw, got.Password, got.Name, got.Address, got.Port, raw)
			}
		}
	}
}

// A "+" in the user part of a link is a plus.
func TestPlusInCredentials(t *testing.T) {
	std := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:\xfb\xef\xbepass>>")) // has "+" in it
	if n := mustNode(t, "ss://"+std+"@example.com:443#n"); n.SS.Method != "aes-128-gcm" {
		t.Errorf("method %q", n.SS.Method)
	}
	if n := mustNode(t, "ss://2022-blake3-aes-128-gcm:AAAA+BBB/A==@example.com:443"); n.SS.Password != "AAAA+BBB/A==" {
		t.Errorf("Shadowsocks 2022 key %q", n.SS.Password)
	}
	if n := mustNode(t, "socks://user:pa+ss@example.com:1080"); n.Proxy.Password != "pa+ss" {
		t.Errorf("proxy password %q", n.Proxy.Password)
	}
	if n := mustNode(t, "socks://us%3Aer:pass@example.com:1080"); n.Proxy.User != "us:er" || n.Proxy.Password != "pass" {
		t.Errorf("proxy user %q password %q", n.Proxy.User, n.Proxy.Password)
	}
}

// A parameter net/url would drop in silence is kept.
func TestOddParametersAreRead(t *testing.T) {
	n := mustNode(t, "ss://YWVzLTEyOC1nY206cGFzcw@example.com:443?plugin=obfs-local;obfs=tls#n")
	if f := ConfigToForm(n); f.SSPlugin != "obfs-local;obfs=tls" {
		t.Errorf("the form lost the plugin: %q", f.SSPlugin)
	}
	if n := mustNode(t, "vless://"+uuid+"@example.com:443?type=ws&path=/a;b%&host=h.example#n"); n.Vless.Path != "/a;b%" || n.Vless.Host2 != "h.example" {
		t.Errorf("path %q host %q", n.Vless.Path, n.Vless.Host2)
	}
	const ech = "a.example+https://192.0.2.1/dns-query"
	if n := mustNode(t, "vless://"+uuid+"@example.com:443?security=tls&ech="+ech+"#n"); n.Vless.ECH != ech {
		t.Errorf("ech %q", n.Vless.ECH)
	}
}

func TestPortsOutOfRange(t *testing.T) {
	for _, port := range []string{"0", "65536", "99999"} {
		if _, err := ParseNode("vless://" + uuid + "@example.com:" + port); err == nil {
			t.Errorf("port %s accepted", port)
		}
	}
	if _, err := ParseNode("vless://example.com:443"); err == nil {
		t.Error("a vless link without a UUID accepted")
	}
}

// Hysteria's own way to write port hopping: in the address.
func TestHysteria2MultiPort(t *testing.T) {
	for _, c := range []struct {
		addr, ports string
		port        int
	}{
		{"example.com:443,20000-30000", "443,20000-30000", 443},
		{"example.com:20000-30000", "20000-30000", 20000},
		{"[2001:db8::1]:443,5000-6000", "443,5000-6000", 443},
		{"example.com:443", "", 443},
		{"example.com", "", 443},
	} {
		n := mustNode(t, "hysteria2://pw@"+c.addr+"/?sni=a.example#n")
		if n.Port != c.port || n.Hysteria2.Ports != c.ports || n.Hysteria2.SNI != "a.example" {
			t.Errorf("%s: port %d, hopping %q, sni %q", c.addr, n.Port, n.Hysteria2.Ports, n.Hysteria2.SNI)
		}
		if f := ConfigToForm(n); f.PortHopping != c.ports {
			t.Errorf("%s: the form has %q", c.addr, f.PortHopping)
		}
	}
}

// One field of the wrong type does not cost the server.
func TestVmessMistypedField(t *testing.T) {
	n := mustNode(t, e26VmessLink(map[string]interface{}{
		"v": 2, "ps": 123, "add": "example.com", "port": "8443", "id": uuid, "net": "ws", "path": "/p", "host": []string{"a.example"},
	}))
	if n.Host != "example.com" || n.Port != 8443 || n.Network != "ws" || n.Vmess.Path != "/p" {
		t.Errorf("got %s:%d %s %q", n.Host, n.Port, n.Network, n.Vmess.Path)
	}
}

// A web address in a name does not cut the name, and is not a proxy; one in
// front of a configuration takes nothing from it.
func TestWebAddressInAName(t *testing.T) {
	vless := "vless://" + uuid + "@example.com:443#Join https://t.me/channel now"
	if got := SplitConfigURLs(vless); len(got) != 1 || got[0] != vless {
		t.Errorf("got %q", got)
	}
	two := SplitConfigURLs("vless://" + uuid + "@example.com:443#a http://user:pw@192.0.2.1:8080")
	if len(two) != 2 {
		t.Errorf("a proxy after a configuration: %q", two)
	}
	if got := SplitConfigURLs("https://sub.example/list?u=vless://x@example.com:443"); len(got) != 0 {
		t.Errorf("a subscription link became %q", got)
	}
}

// Every spelling of a WireGuard key becomes the one sing-box reads.
func TestWireGuardKeySpellings(t *testing.T) {
	want, _ := base64.StdEncoding.DecodeString(wgPub)
	tail := "@example.com:51820?address=10.0.0.2&reserved=AQID&publickey="
	for _, k := range []string{
		wgPub, base64.RawStdEncoding.EncodeToString(want),
		base64.URLEncoding.EncodeToString(want), base64.RawURLEncoding.EncodeToString(want),
	} {
		n := mustNode(t, "wireguard://"+wgPriv+tail+k)
		if n.WireGuard.PublicKey != wgPub {
			t.Errorf("%s read as %s", k, n.WireGuard.PublicKey)
		}
		if r := n.WireGuard.Reserved; len(r) != 3 || r[0] != 1 || r[2] != 3 {
			t.Errorf("reserved %v", r)
		}
	}
}

func TestSeveralJSONDocuments(t *testing.T) {
	links, ok := JSONConfigsInText(`{"type":"trojan","server":"a.example","server_port":443,"password":"x"}
{"type":"trojan","server":"b.example","server_port":443,"password":"x"} and some text`)
	if !ok || len(links) != 2 {
		t.Errorf("ok=%v, %d links", ok, len(links))
	}
}

func TestSchemeOfABrokenProxyLink(t *testing.T) {
	for raw, want := range map[string]string{"socks://": "socks", "socks5://x": "socks", "http://x:y": "http", "ftp://x": ""} {
		if got := SchemeProtocol(raw); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
}

func TestATextIsNotCutInsideACharacter(t *testing.T) {
	if got := CutText("абв", 3); got != "а" {
		t.Errorf("%q", got)
	}
	if got := CutText("ab", 40); got != "ab" {
		t.Errorf("%q", got)
	}
}
