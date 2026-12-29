package enginecfg

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"vair/internal/link"
)

func TestEngineChoiceForXray26(t *testing.T) {
	u := e26UUID
	ss := func(m string) string { return base64.RawURLEncoding.EncodeToString([]byte(m + ":pw")) }
	cases := []struct {
		raw         string
		engine      string
		unsupported bool
	}{
		{"vless://" + u + "@1.2.3.4:443?type=tcp&security=reality&pbk=k&sid=ab&sni=a.com&flow=xtls-rprx-vision", "xray", false},
		{"vless://" + u + "@1.2.3.4:443?type=ws&security=tls&sni=a.com&allowInsecure=1", "singbox", false},
		{"vless://" + u + "@1.2.3.4:443?type=xhttp&security=tls&sni=a.com&allowInsecure=1", "xray", false},
		{"vless://" + u + "@1.2.3.4:443?type=ws&security=tls&allowInsecure=1&pcs=" + strings.Repeat("ab", 32), "xray", false},
		{"vless://" + u + "@1.2.3.4:80?type=ws&path=/", "singbox", false},
		{"vless://" + u + "@example.com:80?type=tcp", "singbox", false},
		{"vless://" + u + "@10.0.0.1:80?type=tcp", "xray", false},
		// VLESS Encryption is encryption to xray, and xray's alone.
		{"vless://" + u + "@1.2.3.4:80?type=tcp&encryption=mlkem768x25519plus.native.0rtt.k", "xray", false},
		{"vless://" + u + "@1.2.3.4:80?type=xhttp", "xray", true},
		// HTTP/2 and QUIC are gone from xray.
		{"vless://" + u + "@1.2.3.4:443?type=http&security=tls&sni=a.com", "singbox", false},
		{"vless://" + u + "@1.2.3.4:443?type=h2&security=tls&sni=a.com", "singbox", false},
		{"vless://" + u + "@1.2.3.4:443?type=quic&security=tls&sni=a.com", "singbox", false},
		{"vless://" + u + "@1.2.3.4:443?type=quic&security=none", "xray", true},
		{"vless://" + u + "@1.2.3.4:443?type=http&security=tls&sni=a.com&pcs=" + strings.Repeat("ab", 32), "xray", true},
		{"vless://" + u + "@1.2.3.4:443?security=xtls&flow=xtls-rprx-direct", "xray", true},
		{"trojan://pw@1.2.3.4:80?security=none", "singbox", false},
		{"trojan://pw@1.2.3.4:443?type=grpc&serviceName=g&sni=a.com", "xray", false},
		// The ciphers xray dropped run on sing-box; one neither has, nowhere.
		{"ss://" + ss("aes-256-gcm") + "@1.2.3.4:8388", "xray", false},
		{"ss://" + ss("chacha20-poly1305") + "@1.2.3.4:8388", "xray", false},
		{"ss://" + ss("aes-256-cfb") + "@1.2.3.4:8388", "singbox", false},
		{"ss://" + ss("rc4-md5") + "@1.2.3.4:8388", "singbox", false},
		{"ss://" + ss("none") + "@1.2.3.4:8388", "singbox", false},
		{"ss://" + ss("plain") + "@1.2.3.4:8388", "singbox", false},
		{"ss://" + ss("bf-cfb") + "@1.2.3.4:8388", "xray", true},
		{"ss://" + ss("aes-256-gcm") + "@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp", "singbox", false},
		{"ss://" + ss("bf-cfb") + "@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp", "xray", true},
		{"ss://" + ss("aes-256-gcm") + "@1.2.3.4:8388/?plugin=kcptun", "xray", true},
		{"hy2://pw@1.2.3.4:443?sni=a.com&obfs=salamander&obfs-password=o", "singbox", false},
		{"tuic://" + u + ":pw@1.2.3.4:443?congestion_control=bbr", "singbox", false},
		{"vless://" + u + "@1.2.3.4:443?security=tls&pcs=notahash", "xray", true},
		// mKCP is xray's; sing-box has neither it nor the tcp "http" disguise
		// over TLS — without TLS its HTTP transport stands in for the disguise.
		{"vless://" + u + "@1.2.3.4:443?type=kcp&seed=abc", "xray", true},
		{"vless://" + u + "@10.0.0.1:443?type=kcp&seed=abc", "xray", false},
		{"vless://" + u + "@1.2.3.4:80?type=tcp&headerType=http", "singbox", false},
		{"vless://" + u + "@1.2.3.4:443?type=tcp&headerType=http&security=tls&allowInsecure=1", "xray", false},
		// From live feeds: security=false, and a finalmask that only fragments
		// the client's first packets (the server never sees it).
		{"vless://" + u + "@203.0.113.228:14430?fp=chrome&host=203.0.113.228&path=%2Fvless&security=false&type=ws", "singbox", false},
		{"vless://" + u + "@104.17.3.81:80?encryption=none&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["0","104","1"]}},{"type":"fragment","settings":{"packets":"1-1"}}]}`) + "&fp=unsafe&host=a.com&path=%2Fw&security=none&type=ws", "singbox", false},
		{"vless://" + u + "@104.17.3.81:80?fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"x"}}]}`) + "&security=none&type=ws", "xray", true},
		// What only xray reads keeps a link that skips the check on xray.
		{"vless://" + u + "@1.2.3.4:443?type=grpc&serviceName=g&security=tls&allowInsecure=1&authority=a.com", "xray", false},
		{"vless://" + u + "@1.2.3.4:443?type=ws&security=tls&allowInsecure=1&ech=AAAA", "xray", false},
		{"vless://" + u + "@1.2.3.4:443?type=tcp&security=tls&allowInsecure=1&flow=xtls-rprx-vision-udp443", "singbox", false},
		{e26VmessLink(map[string]interface{}{"add": "1.2.3.4", "port": 443, "id": u, "net": "ws", "host": "a.com", "path": "/", "tls": "tls", "insecure": "1"}), "singbox", false},
		{e26VmessLink(map[string]interface{}{"add": "1.2.3.4", "port": 443, "id": u, "net": "h2", "host": "a.com", "path": "/", "tls": "tls"}), "singbox", false},
	}
	for _, c := range cases {
		n := mustNode(t, c.raw)
		if got := EngineForNode(n); got != c.engine {
			t.Errorf("%s\n  engine %s, want %s", c.raw, got, c.engine)
		}
		if got := UnsupportedReason(n); (got != "") != c.unsupported {
			t.Errorf("%s\n  unsupported = %q, want %v", c.raw, got, c.unsupported)
		}
	}
}

// The session panel names the browser the first server's handshake copies: the
// link's own before the setting, and nothing where no such handshake is sent.
func TestTheFingerprintIsTheOneSent(t *testing.T) {
	u, ss := e26UUID, base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw"))
	reality := "vless://" + u + "@192.0.2.1:443?type=tcp&security=reality&pbk=k&sid=ab&sni=a.com"
	cases := []struct {
		want string
		raws []string
	}{
		{"firefox", []string{reality}},
		{"safari", []string{reality + "&fp=safari"}},
		{"firefox", []string{"vless://" + u + "@192.0.2.1:443?type=ws&security=tls&sni=a.com&allowInsecure=1"}},
		{"firefox", []string{"anytls://pw@192.0.2.1:443?sni=a.com"}},
		{"firefox", []string{"ss://" + ss + "@192.0.2.1:443?plugin=" + url.QueryEscape("shadow-tls;host=a.com;password=x;version=3")}},
		{"", []string{"vless://" + u + "@192.0.2.1:443?type=xhttp&security=tls&sni=a.com&alpn=h3"}},
		{"", []string{"vless://" + u + "@192.0.2.1:443?type=quic&security=tls&sni=a.com"}},
		{"", []string{"ss://" + ss + "@192.0.2.1:8388"}},
		{"", []string{"hysteria2://pw@192.0.2.1:443?sni=a.com"}},
		{"", []string{"tuic://" + u + ":pw@192.0.2.1:443?sni=a.com"}},
		{"", []string{rawWG}},
		{"", []string{"http://user:pw@192.0.2.1:8080"}},
		// Of a chain, the first server's.
		{"", []string{rawWG, reality}},
		{"firefox", []string{reality, rawWG}},
	}
	o := &Options{Fingerprint: "firefox"}
	for _, c := range cases {
		var nodes []*link.Node
		for _, raw := range c.raws {
			nodes = append(nodes, mustNode(t, raw))
		}
		if got := o.HelloFingerprint(nodes); got != c.want {
			t.Errorf("%v: %q, want %q", c.raws, got, c.want)
		}
	}
}
