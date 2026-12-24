package link

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestXray26ParseLinkParams(t *testing.T) {
	extra := url.QueryEscape(`{"xPaddingBytes":"100-1000","noGRPCHeader":true}`)
	raw := "vless://" + e26UUID + "@1.2.3.4:443?type=xhttp&security=tls&sni=a.example.com&mode=packet-up&extra=" + extra +
		"&pcs=AB:cd&vcn=b.example.com&ech=" + url.QueryEscape("cloudflare-ech.com+https://1.1.1.1/dns-query") +
		"&encryption=mlkem768x25519plus.native.0rtt.KEY&fm=" + url.QueryEscape(`{"udp":[{"type":"noise"}]}`) + "#name"
	p := mustNode(t, raw).Vless
	if p.Network != "xhttp" || p.Mode != "packet-up" || p.SNI != "a.example.com" || JSONObject(p.Extra) == nil {
		t.Fatalf("stream: %+v", p.StreamParams)
	}
	if p.PinnedCertSHA256 != "AB:cd" || p.VerifyCertName != "b.example.com" || !strings.Contains(p.ECH, "+https://") || JSONObject(p.FinalMask) == nil {
		t.Fatalf("tls: %+v", p.StreamParams)
	}
	if !p.HasEncryption() {
		t.Fatalf("encryption not read: %q", p.Encryption)
	}
	for _, s := range []string{"false", "0", "off", "no", "FALSE"} {
		if n := mustNode(t, "vless://"+e26UUID+"@h:1?type=ws&security="+s); n.Vless.Security != "none" {
			t.Errorf("security=%s read as %q, want none", s, n.Vless.Security)
		}
	}
	if n := mustNode(t, "vless://"+e26UUID+"@h:1?type=tcp&encryption=none"); n.Vless.HasEncryption() {
		t.Error("encryption=none read as VLESS Encryption")
	}
	if n := mustNode(t, "vless://"+e26UUID+"@h:1?type=grpc&authority=Auth.example.com&pqv=PQ"); n.Vless.Authority != "Auth.example.com" || n.Vless.Mldsa65Verify != "PQ" {
		t.Errorf("authority/pqv: %+v", n.Vless.StreamParams)
	}
	if n := mustNode(t, "trojan://pw@h:443?security=False"); n.Trojan.Security != "none" {
		t.Errorf("trojan security=False read as %q", n.Trojan.Security)
	}
	if n := mustNode(t, "ss://"+base64.RawURLEncoding.EncodeToString([]byte("AES-256-GCM:pw"))+"@1.2.3.4:8388"); n.SS.Method != "aes-256-gcm" {
		t.Errorf("ss method not lower-cased: %q", n.SS.Method)
	}
}

func TestXray26ParseVmessJSONTypes(t *testing.T) {
	kcp := mustNode(t, e26VmessLink(map[string]interface{}{
		"v": "2", "ps": "k", "add": "1.2.3.4", "port": "443", "id": e26UUID, "net": "kcp", "type": "wechat-video", "path": "seed1",
	})).Vmess
	if kcp.HeaderType != "wechat-video" || kcp.Seed != "seed1" {
		t.Fatalf("kcp: %+v", kcp.StreamParams)
	}
	grpc := mustNode(t, e26VmessLink(map[string]interface{}{
		"add": "1.2.3.4", "port": 443, "id": e26UUID, "net": "grpc", "type": "multi", "path": "svc", "host": "auth.example.com", "tls": "tls",
		"insecure": "1", "pcs": strings.Repeat("ab", 32), "vcn": "name.example.com",
	})).Vmess
	if grpc.Mode != "multi" || grpc.ServiceName != "svc" || grpc.Authority != "auth.example.com" {
		t.Fatalf("grpc: %+v", grpc.StreamParams)
	}
	if !grpc.AllowInsecure || grpc.PinnedCertSHA256 == "" || grpc.VerifyCertName != "name.example.com" {
		t.Fatalf("grpc cert check: %+v", grpc.StreamParams)
	}
	for _, v := range []interface{}{"1", 1, true, "true"} {
		n := mustNode(t, e26VmessLink(map[string]interface{}{"add": "1.2.3.4", "port": 443, "id": e26UUID, "net": "ws", "tls": "tls", "insecure": v}))
		if !n.Vmess.AllowInsecure {
			t.Errorf("insecure=%v not read", v)
		}
	}
	xh := mustNode(t, e26VmessLink(map[string]interface{}{"add": "1.2.3.4", "port": 443, "id": e26UUID, "net": "xhttp", "type": "stream-one", "tls": "tls"})).Vmess
	if xh.Mode != "stream-one" {
		t.Fatalf("xhttp mode: %+v", xh.StreamParams)
	}
}

func TestDedupKeyForXray26Params(t *testing.T) {
	u := e26UUID
	same := [][2]string{
		{"vless://" + u + "@h:443?type=ws&security=false", "vless://" + u + "@h:443?type=ws&security=none"},
		{"vless://" + u + "@h:443?type=tcp", "vless://" + u + "@h:443?type=tcp&encryption=none"},
		{"vless://" + u + "@h:443?type=grpc&authority=A.com", "vless://" + u + "@h:443?type=grpc&authority=a.com"},
	}
	for _, c := range same {
		if DedupKey(c[0]) != DedupKey(c[1]) {
			t.Errorf("should be one config:\n  %s\n  %s", c[0], c[1])
		}
	}
	differ := [][2]string{
		{"vless://" + u + "@h:80", "vless://" + u + "@h:80?encryption=mlkem768x25519plus.native.0rtt.k"},
		{"vless://" + u + "@h:443?type=xhttp", "vless://" + u + "@h:443?type=xhttp&extra=%7B%7D"},
		{"vless://" + u + "@h:443?security=reality&pbk=k", "vless://" + u + "@h:443?security=reality&pbk=k&pqv=v"},
		{"vless://" + u + "@h:443?security=tls", "vless://" + u + "@h:443?security=tls&ech=AAAA"},
		{"vless://" + u + "@h:443?type=grpc&serviceName=s", "vless://" + u + "@h:443?type=grpc&serviceName=s&authority=a.com"},
		{"trojan://pw@h:443?type=ws", "trojan://pw@h:443?type=ws&fm=%7B%7D"},
		{e26VmessLink(map[string]interface{}{"add": "h", "port": 443, "id": u, "net": "ws", "tls": "tls"}),
			e26VmessLink(map[string]interface{}{"add": "h", "port": 443, "id": u, "net": "ws", "tls": "tls", "insecure": "1"})},
		{e26VmessLink(map[string]interface{}{"add": "h", "port": 443, "id": u, "net": "ws", "tls": "tls"}),
			e26VmessLink(map[string]interface{}{"add": "h", "port": 443, "id": u, "net": "ws", "tls": "tls", "pcs": strings.Repeat("ab", 32)})},
	}
	for _, c := range differ {
		if DedupKey(c[0]) == DedupKey(c[1]) {
			t.Errorf("should be two configs:\n  %s\n  %s", c[0], c[1])
		}
	}
	// The key of a link with none of the new parameters is the one it had:
	// they are appended only when present, and the store keeps a hash of it
	// (and the stability figures are filed under that hash).
	for _, raw := range []string{
		"vless://" + u + "@h:443?type=ws&security=tls&sni=a.com&path=%2Fws",
		"trojan://pw@h:443?type=grpc&serviceName=g",
		e26VmessLink(map[string]interface{}{"add": "h", "port": 443, "id": u, "net": "grpc", "host": "a.com", "path": "svc", "tls": "tls"}),
		e26VmessLink(map[string]interface{}{"add": "h", "port": 443, "id": u, "net": "kcp", "type": "srtp", "path": "seed"}),
	} {
		if k := DedupKey(raw); strings.Contains(k, "=") {
			t.Errorf("%s: key gained a field: %q", raw, k)
		}
	}
}
