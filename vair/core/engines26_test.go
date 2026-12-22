package core

// The configurations written for xray 26 and sing-box 1.14, tested the way
// vair-collector tests the same builders: the parsers, the engine choice, the
// builders' output, dedup, the engines' failure lines — and, when the engines
// are there (bin/, from scripts/download-engines.ps1, or VAIR_TEST_XRAY /
// VAIR_TEST_SINGBOX), every configuration run through the engine's own check
// (`xray run -test`, `sing-box check`), and pings through local xray and
// sing-box servers.
//
//	go test ./core/ -run 'Engine|Xray26|Singbox14' -v

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const e26UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

// e26Engines finds the engines for the tests that run them: VAIR_TEST_XRAY /
// VAIR_TEST_SINGBOX, else the ones scripts/download-engines.* put in bin/. "" for
// one that is not there.
func e26Engines(t *testing.T) (xray, singbox string) {
	t.Helper()
	find := func(env string, names ...string) string {
		if p := os.Getenv(env); p != "" {
			if abs, err := filepath.Abs(p); err == nil {
				if _, err := os.Stat(abs); err == nil {
					return abs
				}
			}
			t.Fatalf("%s=%s: no such file", env, p)
		}
		for _, n := range names {
			p := filepath.Join("..", "bin", n)
			if _, err := os.Stat(p); err == nil {
				abs, _ := filepath.Abs(p)
				return abs
			}
		}
		return ""
	}
	return find("VAIR_TEST_XRAY", "xray.exe", "xray"), find("VAIR_TEST_SINGBOX", "sing-box.exe", "sing-box")
}

// e26UseEngines registers the engines for withEngine for the rest of the test.
func e26UseEngines(t *testing.T, xray, singbox string) {
	state.mu.Lock()
	prevX, prevS := state.xrayBin, state.singboxBin
	state.xrayBin, state.singboxBin = xray, singbox
	state.mu.Unlock()
	t.Cleanup(func() {
		state.mu.Lock()
		state.xrayBin, state.singboxBin = prevX, prevS
		state.mu.Unlock()
	})
}

func e26VmessLink(m map[string]interface{}) string {
	b, _ := json.Marshal(m)
	return "vmess://" + base64.StdEncoding.EncodeToString(b)
}

func e26ToJSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// ─────────────────────────── parsing ────────────────────────────

func TestXray26ParseLinkParams(t *testing.T) {
	extra := url.QueryEscape(`{"xPaddingBytes":"100-1000","noGRPCHeader":true}`)
	raw := "vless://" + e26UUID + "@1.2.3.4:443?type=xhttp&security=tls&sni=a.example.com&mode=packet-up&extra=" + extra +
		"&pcs=AB:cd&vcn=b.example.com&ech=" + url.QueryEscape("cloudflare-ech.com+https://1.1.1.1/dns-query") +
		"&encryption=mlkem768x25519plus.native.0rtt.KEY&fm=" + url.QueryEscape(`{"udp":[{"type":"noise"}]}`) + "#name"
	p := mustNode(t, raw).Vless
	if p.Network != "xhttp" || p.Mode != "packet-up" || p.SNI != "a.example.com" || jsonObject(p.Extra) == nil {
		t.Fatalf("stream: %+v", p.StreamParams)
	}
	if p.PinnedCertSHA256 != "AB:cd" || p.VerifyCertName != "b.example.com" || !strings.Contains(p.ECH, "+https://") || jsonObject(p.FinalMask) == nil {
		t.Fatalf("tls: %+v", p.StreamParams)
	}
	if !p.hasVlessEncryption() {
		t.Fatalf("encryption not read: %q", p.Encryption)
	}
	for _, s := range []string{"false", "0", "off", "no", "FALSE"} {
		if n := mustNode(t, "vless://"+e26UUID+"@h:1?type=ws&security="+s); n.Vless.Security != "none" {
			t.Errorf("security=%s read as %q, want none", s, n.Vless.Security)
		}
	}
	if n := mustNode(t, "vless://"+e26UUID+"@h:1?type=tcp&encryption=none"); n.Vless.hasVlessEncryption() {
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

// ─────────────────────────── engine choice ──────────────────────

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
		if got := engineForNode(n); got != c.engine {
			t.Errorf("%s\n  engine %s, want %s", c.raw, got, c.engine)
		}
		if got := nodeUnsupportedReason(n); (got != "") != c.unsupported {
			t.Errorf("%s\n  unsupported = %q, want %v", c.raw, got, c.unsupported)
		}
	}
}

// ─────────────────────────── builders ───────────────────────────

func e26XrayOutbound(t *testing.T, raw string) (map[string]interface{}, string) {
	t.Helper()
	cfg := buildXrayConfigForNode(mustNode(t, raw), 1080, -1, "", "", "", "")
	if cfg == nil {
		t.Fatalf("no xray config for %s", raw)
	}
	return cfg["outbounds"].([]interface{})[0].(map[string]interface{}), e26ToJSON(cfg)
}

func e26SingboxOutbound(t *testing.T, raw string) (map[string]interface{}, string) {
	t.Helper()
	out := singboxOutboundForNode(mustNode(t, raw))
	if out == nil {
		t.Fatalf("no sing-box outbound for %s", raw)
	}
	return out, e26ToJSON(out)
}

func TestXray26BuilderWritesNoRemovedFields(t *testing.T) {
	_, s := e26XrayOutbound(t, "vless://"+e26UUID+"@1.2.3.4:443?type=ws&security=tls&host=cdn.example.com&allowInsecure=1&path=%2F%3Fed%3D2048")
	for _, bad := range []string{"allowInsecure", `"headers":{"Host"`, `"settings":{"domainStrategy"`} {
		if strings.Contains(s, bad) {
			t.Errorf("xray config carries %s: %s", bad, s)
		}
	}
	for _, want := range []string{`"serverName":"cdn.example.com"`, `"host":"cdn.example.com"`, `"sockopt":{"domainStrategy":"UseIP`} {
		if !strings.Contains(s, want) {
			t.Errorf("xray config lacks %s: %s", want, s)
		}
	}
}

func TestXray26KCPFinalMask(t *testing.T) {
	ob, s := e26XrayOutbound(t, "vless://"+e26UUID+"@10.0.0.1:443?type=kcp&headerType=wechat-video&seed=abc")
	want := `"finalmask":{"udp":[{"settings":{"value":"abc"},"type":"mkcp-legacy"},{"settings":{"header":"wechat"},"type":"mkcp-legacy"}]}`
	if !strings.Contains(s, want) {
		t.Fatalf("kcp finalmask: %s", s)
	}
	if kcp := ob["streamSettings"].(map[string]interface{})["kcpSettings"]; e26ToJSON(kcp) != "{}" {
		t.Errorf("kcpSettings = %s, want {} (header/seed are ignored by xray 26)", e26ToJSON(kcp))
	}
	// No seed: the old default XOR; the dns disguise queries host=.
	_, s = e26XrayOutbound(t, "vless://"+e26UUID+"@10.0.0.1:443?type=mkcp&headerType=dns&host=example.com")
	if !strings.Contains(s, `"udp":[{"type":"mkcp-legacy"},{"settings":{"header":"dns","value":"example.com"},"type":"mkcp-legacy"}]`) {
		t.Errorf("kcp dns finalmask: %s", s)
	}
	// A finalmask from the link is the whole description.
	_, s = e26XrayOutbound(t, "vless://"+e26UUID+"@10.0.0.1:443?type=kcp&seed=abc&fm="+url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"p"}}]}`))
	if !strings.Contains(s, `"finalmask":{"udp":[{"settings":{"password":"p"},"type":"salamander"}]}`) {
		t.Errorf("fm= should win over the derived mask: %s", s)
	}
}

func TestXray26BuilderCarriesNewParams(t *testing.T) {
	enc := "mlkem768x25519plus.native.0rtt.KEY"
	ob, _ := e26XrayOutbound(t, "vless://"+e26UUID+"@1.2.3.4:80?type=tcp&encryption="+enc)
	if e26ToJSON(ob["settings"]) != `{"vnext":[{"address":"1.2.3.4","port":80,"users":[{"encryption":"`+enc+`","id":"`+e26UUID+`"}]}]}` {
		t.Errorf("vless encryption: %s", e26ToJSON(ob["settings"]))
	}
	_, s := e26XrayOutbound(t, "vless://"+e26UUID+"@1.2.3.4:443?type=grpc&serviceName=g&mode=multi&authority=a.com&security=tls&sni=a.com")
	if !strings.Contains(s, `"grpcSettings":{"authority":"a.com","multiMode":true,"serviceName":"g"}`) {
		t.Errorf("grpc: %s", s)
	}
	_, s = e26XrayOutbound(t, "vless://"+e26UUID+"@1.2.3.4:443?type=xhttp&security=tls&sni=a.com&extra="+url.QueryEscape(`{"xPaddingBytes":"100-1000"}`))
	if !strings.Contains(s, `"extra":{"xPaddingBytes":"100-1000"}`) {
		t.Errorf("xhttp extra: %s", s)
	}
	_, s = e26XrayOutbound(t, "vless://"+e26UUID+"@1.2.3.4:443?type=tcp&security=tls&sni=a.com&ech=AAAA")
	if !strings.Contains(s, `"echConfigList":"AAAA"`) {
		t.Errorf("ech: %s", s)
	}
	_, s = e26XrayOutbound(t, "vless://"+e26UUID+"@1.2.3.4:443?type=tcp&security=reality&pbk=k&sni=a.com&pqv=PQ")
	if !strings.Contains(s, `"mldsa65Verify":"PQ"`) {
		t.Errorf("pqv: %s", s)
	}
	// The tcp "http" disguise, for VLESS and Trojan too (it was vmess only).
	_, s = e26XrayOutbound(t, "trojan://pw@10.0.0.1:80?security=none&type=tcp&headerType=http&host=a.com,b.com&path=%2Fx")
	if !strings.Contains(s, `"tcpSettings":{"header":{"request":{"headers":{"Host":["a.com","b.com"]},"path":["/x"]},"type":"http"}}`) {
		t.Errorf("tcp http header: %s", s)
	}
}

// Like v2rayN: a TLS link dialled by IP, with no sni= but a host=, presents
// the Host header's name — and that is put in place before the server's own
// address could be.
func TestXray26SNIFromHost(t *testing.T) {
	n := mustNode(t, "vless://"+e26UUID+"@104.16.1.1:443?type=ws&security=tls&host=cdn.example.com,b.example.com&path=%2F")
	if err := preResolveHost(n); err != nil {
		t.Fatal(err)
	}
	if n.Vless.SNI != "cdn.example.com" {
		t.Errorf("SNI = %q, want the first host", n.Vless.SNI)
	}
	out, _ := e26SingboxOutbound(t, "vless://"+e26UUID+"@104.16.1.1:443?type=ws&security=tls&host=cdn.example.com&allowInsecure=1")
	if sn := out["tls"].(map[string]interface{})["server_name"]; sn != "cdn.example.com" {
		t.Errorf("sing-box server_name = %v", sn)
	}
	// An explicit sni= wins; REALITY's name is never the Host header's.
	n = mustNode(t, "vless://"+e26UUID+"@104.16.1.1:443?type=ws&security=tls&host=cdn.example.com&sni=real.example.com")
	_ = preResolveHost(n)
	if n.Vless.SNI != "real.example.com" {
		t.Errorf("sni= lost: %q", n.Vless.SNI)
	}
	n = mustNode(t, "vless://"+e26UUID+"@104.16.1.1:443?type=tcp&security=reality&pbk=k&host=cdn.example.com")
	_ = preResolveHost(n)
	if n.Vless.SNI != "" {
		t.Errorf("REALITY took the Host header as its name: %q", n.Vless.SNI)
	}
}

func TestSingbox14Outbounds(t *testing.T) {
	// fp= outside sing-box's set falls back to Settings (chrome); no alpn for ws.
	out, s := e26SingboxOutbound(t, "vless://"+e26UUID+"@1.2.3.4:443?type=ws&security=tls&sni=a.com&allowInsecure=1&fp=unsafe&alpn=h2,http/1.1&path=%2Fws%3Fed%3D2048")
	tls := out["tls"].(map[string]interface{})
	if fp := tls["utls"].(map[string]interface{})["fingerprint"]; fp != "chrome" {
		t.Errorf("fingerprint = %v, want chrome", fp)
	}
	if _, has := tls["alpn"]; has {
		t.Errorf("ws over TLS must not ask for h2: %s", s)
	}
	tr := out["transport"].(map[string]interface{})
	if tr["path"] != "/ws" || tr["max_early_data"] != 2048 || tr["early_data_header_name"] != "Sec-WebSocket-Protocol" {
		t.Errorf("early data: %s", s)
	}
	// alpn stays for a transport that can use it.
	out, _ = e26SingboxOutbound(t, "vless://"+e26UUID+"@1.2.3.4:443?type=grpc&serviceName=g&security=tls&allowInsecure=1&alpn=h2")
	if a := e26ToJSON(out["tls"].(map[string]interface{})["alpn"]); a != `["h2"]` {
		t.Errorf("grpc alpn = %s", a)
	}
	// vision-udp443 is vision to sing-box; the legacy flows exist nowhere.
	out, _ = e26SingboxOutbound(t, "vless://"+e26UUID+"@1.2.3.4:443?type=tcp&security=tls&allowInsecure=1&flow=xtls-rprx-vision-udp443")
	if out["flow"] != "xtls-rprx-vision" {
		t.Errorf("flow = %v", out["flow"])
	}
	if singboxOutboundForNode(mustNode(t, "vless://"+e26UUID+"@1.2.3.4:443?type=tcp&security=tls&allowInsecure=1&flow=xtls-rprx-direct")) != nil {
		t.Error("a legacy XTLS flow reached sing-box")
	}
	// The tcp "http" disguise without TLS is sing-box's HTTP transport.
	out, s = e26SingboxOutbound(t, "vless://"+e26UUID+"@1.2.3.4:80?type=tcp&headerType=http&host=a.com&path=%2Fh")
	if e26ToJSON(out["transport"]) != `{"host":["a.com"],"method":"GET","path":"/h","type":"http"}` {
		t.Errorf("tcp http: %s", s)
	}
	// QUIC, over TLS only.
	out, _ = e26SingboxOutbound(t, "vless://"+e26UUID+"@1.2.3.4:443?type=quic&security=tls&sni=a.com")
	if e26ToJSON(out["transport"]) != `{"type":"quic"}` {
		t.Errorf("quic transport: %s", e26ToJSON(out["transport"]))
	}
	// sing-box will not dial QUIC with uTLS, though its config check passes.
	if _, has := out["tls"].(map[string]interface{})["utls"]; has {
		t.Errorf("quic with uTLS: %s", e26ToJSON(out["tls"]))
	}
	// Plaintext Trojan stays plaintext.
	out, _ = e26SingboxOutbound(t, "trojan://pw@1.2.3.4:80?security=none&type=tcp")
	if _, has := out["tls"]; has {
		t.Errorf("trojan security=none got TLS: %s", e26ToJSON(out))
	}
	// A finalmask fragmenting the ClientHello is sing-box's own fragment.
	out, _ = e26SingboxOutbound(t, "vless://"+e26UUID+"@1.2.3.4:443?type=ws&security=tls&sni=a.com&allowInsecure=1&fm="+
		url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"100-200"}}]}`))
	if out["tls"].(map[string]interface{})["fragment"] != true {
		t.Errorf("fragment: %s", e26ToJSON(out["tls"]))
	}
	// Shadowsocks: the names sing-box knows.
	for in, want := range map[string]string{
		"chacha20-poly1305": "chacha20-ietf-poly1305", "xchacha20-poly1305": "xchacha20-ietf-poly1305",
		"aead_aes_128_gcm": "aes-128-gcm", "plain": "none", "aes-256-cfb": "aes-256-cfb", "RC4-MD5": "rc4-md5",
	} {
		out, _ := e26SingboxOutbound(t, "ss://"+base64.RawURLEncoding.EncodeToString([]byte(in+":pw"))+"@1.2.3.4:8388")
		if out["method"] != want {
			t.Errorf("ss %s → %v, want %s", in, out["method"], want)
		}
	}
}

func TestSingbox14EarlyDataPath(t *testing.T) {
	for in, want := range map[string]struct {
		path string
		ed   int
	}{
		"/ws?ed=2048":     {"/ws", 2048},
		"/ws?ed=2048&x=1": {"/ws?x=1", 2048},
		"/?ed=2560":       {"/", 2560},
		"/ws":             {"/ws", 0},
		"/ws?ed=abc":      {"/ws?ed=abc", 0},
	} {
		if p, ed := splitEarlyData(in); p != want.path || ed != want.ed {
			t.Errorf("splitEarlyData(%q) = %q %d, want %q %d", in, p, ed, want.path, want.ed)
		}
	}
}

// ─────────────────────────── dedup ──────────────────────────────

func TestDedupKeyForXray26Params(t *testing.T) {
	u := e26UUID
	same := [][2]string{
		{"vless://" + u + "@h:443?type=ws&security=false", "vless://" + u + "@h:443?type=ws&security=none"},
		{"vless://" + u + "@h:443?type=tcp", "vless://" + u + "@h:443?type=tcp&encryption=none"},
		{"vless://" + u + "@h:443?type=grpc&authority=A.com", "vless://" + u + "@h:443?type=grpc&authority=a.com"},
	}
	for _, c := range same {
		if dedupKey(c[0]) != dedupKey(c[1]) {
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
		if dedupKey(c[0]) == dedupKey(c[1]) {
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
		if k := dedupKey(raw); strings.Contains(k, "=") {
			t.Errorf("%s: key gained a field: %q", raw, k)
		}
	}
}

// ─────────────────────────── engine errors ──────────────────────

func TestEngineFailureLine(t *testing.T) {
	xrayOut := "Xray 26.11.9 (Xray, Penetrates Everything.)\nA unified platform for anti-censorship.\n" +
		"2026/11/27 17:46:14.249308 [Warning] common/errors: The feature WebSocket transport is deprecated\n" +
		"Failed to start: main: failed to load config files: [x.json] > infra/conf: failed to build outbound config with tag proxy > infra/conf: vless without TLS or other encryption is prohibited unless the server address is a private IP or domain\n"
	if got := engineFailure(xrayOut); got != "vless without TLS or other encryption is prohibited unless the server address is a private IP or domain" {
		t.Errorf("xray: %q", got)
	}
	insecure := "Failed to start: main: … > common/errors: The feature \"allowInsecure\" has been removed and migrated to \"pinnedPeerCertSha256\"(pcs)"
	if got := engineErrorText("xray", engineFailure(insecure)); got != allowInsecureRemoved {
		t.Errorf("allowInsecure: %q", got)
	}
	sb := "\x1b[36mINFO\x1b[0m[0000] network: updated default interface\n\x1b[31mFATAL\x1b[0m[0000] create service: initialize outbound[0]: unknown method: rc4\n"
	if got := engineFailure(sb); got != "create service: initialize outbound[0]: unknown method: rc4" {
		t.Errorf("sing-box: %q", got)
	}
	if got := engineFailure("FATAL[0000] decode config at x.json: outbounds[0].tls.utls.fingerprint: unknown uTLS fingerprint: unsafe\n"); got != "decode config at x.json: outbounds[0].tls.utls.fingerprint: unknown uTLS fingerprint: unsafe" {
		t.Errorf("sing-box, no colour: %q", got)
	}
	if got := engineFailure("\n\n"); got != "" {
		t.Errorf("no output: %q", got)
	}
}

func TestEngineOutputIsCapped(t *testing.T) {
	o := newEngineOutput()
	chunk := []byte(strings.Repeat("x", 1000))
	for i := 0; i < 100; i++ {
		if n, err := o.Write(chunk); n != len(chunk) || err != nil {
			t.Fatalf("write = %d, %v", n, err)
		}
	}
	if l := len(o.String()); l != o.max {
		t.Errorf("kept %d bytes, want the cap %d", l, o.max)
	}
}

// ─────────────────────────── real engines ───────────────────────

// e26Check runs a configuration through the engine's own check and returns its
// complaint ("" when the configuration is accepted).
func e26Check(t *testing.T, engine, bin string, cfg map[string]interface{}) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), engine+".json")
	if err := os.WriteFile(path, []byte(e26ToJSON(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	var cmd *exec.Cmd
	if engine == "singbox" {
		cmd = exec.Command(bin, "check", "--disable-color", "-c", path)
	} else {
		cmd = exec.Command(bin, "run", "-test", "-c", path)
	}
	prepareProc(cmd)
	out, err := cmd.CombinedOutput()
	if engine == "xray" {
		if strings.Contains(string(out), "Configuration OK") {
			return ""
		}
		return firstNonEmpty(engineFailure(string(out)), "no \"Configuration OK\"")
	}
	if err != nil {
		return firstNonEmpty(engineFailure(string(out)), err.Error())
	}
	return ""
}

// e26Links is a cross-section of the links found in public lists, old and new.
func e26Links(xray string) []string {
	enc := "mlkem768x25519plus.native.0rtt.j7Z_2zZ3AB2LWqSQSkCDJ7FpPO3g5CCbedobbt2d5mE"
	pqv := ""
	if out, err := exec.Command(xray, "mldsa65").CombinedOutput(); err == nil {
		if m := regexp.MustCompile(`Verify:\s*(\S+)`).FindSubmatch(out); m != nil {
			pqv = string(m[1])
		}
	}
	ss := func(m string) string { return base64.RawURLEncoding.EncodeToString([]byte(m + ":pw")) }
	ss22 := base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA=="))
	u := e26UUID
	links := []string{
		"vless://" + u + "@1.2.3.4:443?type=tcp&security=reality&pbk=f0t9RFXG_pGhn8pfk3eo5ht1sjKXvnZSrgfvmrORpHY&sid=ab&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#reality",
		"vless://" + u + "@1.2.3.4:443?type=xhttp&security=reality&pbk=f0t9RFXG_pGhn8pfk3eo5ht1sjKXvnZSrgfvmrORpHY&sni=a.com&mode=stream-one#xhttp-reality",
		"vless://" + u + "@104.16.1.1:443?type=ws&security=tls&host=a.example.com&sni=a.example.com&path=%2F%3Fed%3D2048&allowInsecure=1&fp=randomized#cf-insecure",
		"vless://" + u + "@104.16.1.1:443?type=ws&security=tls&host=a.example.com&path=%2F&alpn=h2,http/1.1&allowInsecure=1&fp=unsafe#cf-insecure-alpn",
		"vless://" + u + "@104.16.1.1:443?type=ws&security=tls&host=a.example.com&path=%2F&alpn=h2,http/1.1#cf",
		"vless://" + u + "@1.2.3.4:80?type=ws&path=%2Fws&host=a.com#plain-public",
		"vless://" + u + "@1.2.3.4:80?type=ws&path=%2Fws%3Fed%3D2048&host=a.com&security=false#plain-public-ed",
		"vless://" + u + "@1.2.3.4:80?type=httpupgrade&path=%2Fhu&host=a.com#hu-plain",
		"vless://" + u + "@10.0.0.1:80?type=tcp#plain-private",
		"vless://" + u + "@1.2.3.4:80?type=tcp&encryption=" + enc + "#vless-enc",
		"vless://" + u + "@1.2.3.4:443?type=xhttp&security=tls&sni=a.com&mode=packet-up&extra=" + url.QueryEscape(`{"xPaddingBytes":"100-1000","noGRPCHeader":true}`) + "#xhttp-extra",
		"vless://" + u + "@1.2.3.4:443?type=grpc&security=tls&sni=a.com&serviceName=g&mode=multi&authority=a.com&alpn=h2#grpc",
		"vless://" + u + "@1.2.3.4:443?type=grpc&security=tls&sni=a.com&serviceName=g&allowInsecure=1#grpc-insecure",
		"vless://" + u + "@1.2.3.4:443?type=http&security=tls&sni=a.com&path=%2Fh2&host=a.com#h2",
		"vless://" + u + "@1.2.3.4:443?type=quic&security=tls&sni=a.com#quic",
		"vless://" + u + "@10.0.0.1:443?type=kcp&headerType=wechat-video&seed=abc#kcp",
		"vless://" + u + "@10.0.0.1:443?type=kcp&headerType=dns&host=example.com#kcp-dns",
		"vless://" + u + "@10.0.0.1:443?type=kcp#kcp-plain",
		"vless://" + u + "@1.2.3.4:443?type=kcp&security=tls&sni=a.com#kcp-tls",
		"vless://" + u + "@1.2.3.4:443?type=tcp&security=tls&sni=a.com&pcs=" + strings.Repeat("e3", 32) + "&vcn=b.com#pin",
		"vless://" + u + "@1.2.3.4:443?type=tcp&security=tls&sni=a.com&ech=" + url.QueryEscape("cloudflare-ech.com+https://1.1.1.1/dns-query") + "#ech",
		"vless://" + u + "@1.2.3.4:443?type=tcp&security=tls&sni=a.com&fm=" + url.QueryEscape(`{"udp":[{"type":"noise"}]}`) + "#fm",
		"vless://" + u + "@1.2.3.4:443?type=ws&security=tls&sni=a.com&allowInsecure=1&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["0","104","1"]}}]}`) + "#fm-frag-insecure",
		"vless://" + u + "@1.2.3.4:443?type=ws&security=tls&sni=a.com&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"100-200","interval":"10-20"}}]}`) + "#fm-frag-xray",
		"vless://" + u + "@1.2.3.4:443?type=tcp&security=tls&sni=a.com&allowInsecure=1&flow=xtls-rprx-vision-udp443#vision-udp443-insecure",
		"vless://" + u + "@10.0.0.1:80?type=tcp&headerType=http&host=a.com&path=%2F#tcp-http",
		"vless://" + u + "@1.2.3.4:80?type=tcp&headerType=http&host=a.com&path=%2F#tcp-http-public",
		"vless://" + u + "@1.2.3.4:443?type=tcp&headerType=http&host=a.com&security=tls&sni=a.com#tcp-http-tls",
		"trojan://pw@1.2.3.4:80?security=none&type=tcp&headerType=http&host=a.com#trojan-tcp-http-public",
		"trojan://pw@1.2.3.4:443?type=ws&security=tls&sni=a.com&path=%2F#trojan-ws",
		"trojan://pw@1.2.3.4:443?type=grpc&serviceName=g&sni=a.com&allowInsecure=1#trojan-grpc-insecure",
		"trojan://pw@1.2.3.4:80?security=none&type=tcp#trojan-plain",
		"trojan://pw@1.2.3.4:443?type=http&sni=a.com#trojan-h2",
		e26VmessLink(map[string]interface{}{"v": "2", "ps": "vm-ws", "add": "1.2.3.4", "port": "443", "id": u, "aid": "0", "net": "ws", "host": "a.com", "path": "/", "tls": "tls", "sni": "a.com"}),
		e26VmessLink(map[string]interface{}{"v": "2", "ps": "vm-insecure", "add": "1.2.3.4", "port": 443, "id": u, "net": "ws", "host": "a.com", "path": "/", "tls": "tls", "insecure": "1"}),
		e26VmessLink(map[string]interface{}{"v": "2", "ps": "vm-h2", "add": "1.2.3.4", "port": 443, "id": u, "net": "h2", "host": "a.com", "path": "/", "tls": "tls"}),
		e26VmessLink(map[string]interface{}{"v": "2", "ps": "vm-kcp", "add": "1.2.3.4", "port": 443, "id": u, "net": "kcp", "type": "srtp", "path": "seed"}),
		e26VmessLink(map[string]interface{}{"v": "2", "ps": "vm-tcp-http", "add": "1.2.3.4", "port": 80, "id": u, "net": "tcp", "type": "http", "host": "a.com", "path": "/x"}),
		e26VmessLink(map[string]interface{}{"v": "2", "ps": "vm-grpc", "add": "1.2.3.4", "port": 443, "id": u, "net": "grpc", "type": "multi", "host": "a.com", "path": "svc", "tls": "tls"}),
		e26VmessLink(map[string]interface{}{"v": "2", "ps": "vm-pcs", "add": "1.2.3.4", "port": 443, "id": u, "net": "tcp", "tls": "tls", "sni": "a.com", "pcs": strings.Repeat("e3", 32)}),
		e26VmessLink(map[string]interface{}{"v": "2", "ps": "vm-aid", "add": "1.2.3.4", "port": 80, "id": u, "aid": 64, "net": "tcp"}),
		"ss://" + ss("aes-256-gcm") + "@1.2.3.4:8388#ss-gcm",
		"ss://" + ss("chacha20-poly1305") + "@1.2.3.4:8388#ss-chacha",
		"ss://" + ss22 + "@1.2.3.4:8388#ss2022",
		"ss://" + ss("aes-256-cfb") + "@1.2.3.4:8388#ss-cfb",
		"ss://" + ss("aes-192-gcm") + "@1.2.3.4:8388#ss-192",
		"ss://" + ss("rc4-md5") + "@1.2.3.4:8388#ss-rc4",
		"ss://" + ss("none") + "@1.2.3.4:8388#ss-none",
		"ss://" + ss("plain") + "@1.2.3.4:8388#ss-plain",
		"ss://" + ss("aes-256-gcm") + "@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Da.com#ss-obfs",
		"ss://" + ss("aes-256-gcm") + "@1.2.3.4:8388/?plugin=v2ray-plugin%3Btls%3Bhost%3Da.com#ss-v2ray-plugin",
		"hysteria2://pw@1.2.3.4:443?sni=a.com&insecure=1&obfs=salamander&obfs-password=o#hy2",
		"hy2://pw@example.com:443#hy2-domain",
		"tuic://" + u + ":pw@1.2.3.4:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=a.com#tuic",
	}
	if pqv != "" {
		links = append(links, "vless://"+u+"@1.2.3.4:443?type=tcp&security=reality&pbk=f0t9RFXG_pGhn8pfk3eo5ht1sjKXvnZSrgfvmrORpHY&sid=ab&sni=a.com&pqv="+pqv+"#reality-pqv")
	}
	return links
}

// Every configuration the program would hand an engine, checked by the binary
// that has to read it.
func TestEngineAcceptsGeneratedConfigs(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	links := e26Links(xray)
	for _, raw := range links {
		n := mustNode(t, raw)
		if r := nodeUnsupportedReason(n); r != "" {
			t.Errorf("%s: unexpectedly unsupported: %s", n.Name, r)
			continue
		}
		engine := engineForNode(n)
		var cfg map[string]interface{}
		bin := xray
		if engine == "singbox" {
			cfg, bin = buildSingboxTestConfig(n, 18888), singbox
		} else {
			cfg = buildXrayConfigForNode(n, 18888, -1, "", "", "", "")
		}
		if cfg == nil {
			t.Errorf("%s: no %s config", n.Name, engine)
			continue
		}
		if msg := e26Check(t, engine, bin, cfg); msg != "" {
			t.Errorf("%s: %s rejects the config: %s\n  %s", n.Name, engine, msg, e26ToJSON(cfg["outbounds"].([]interface{})[0]))
		}
	}
	t.Logf("%d links checked", len(links))
}

// ─────────────────────────── end to end ─────────────────────────

// e26SelfSigned writes an ECDSA P-256 certificate for name (Hysteria2's Chrome
// parrot cannot verify Ed25519) and returns the files and the DER's SHA-256.
func e26SelfSigned(t *testing.T, dir, name string) (certFile, keyFile, sha string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	sum := sha256.Sum256(der)
	return certFile, keyFile, hex.EncodeToString(sum[:])
}

// e26Server starts an engine as a test server and waits for its TCP ports.
// It is stopped by its own PID when the test ends.
func e26Server(t *testing.T, bin string, args []string, cfg map[string]interface{}, ports ...int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.json")
	if err := os.WriteFile(path, []byte(e26ToJSON(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	out := newEngineOutput()
	cmd := exec.Command(bin, append(args, path)...)
	cmd.Stdout, cmd.Stderr = out, out
	prepareProc(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for _, p := range ports {
		if !waitForPort(p, time.Now().Add(10*time.Second)) {
			t.Fatalf("%s server did not open port %d:\n%s", filepath.Base(bin), p, out.String())
		}
	}
}

func e26FreePort(t *testing.T) int {
	p, err := findFreePort()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestEngineEndToEnd pings through local xray and sing-box servers, one link
// per path the engine choice can take, so the generated client configurations
// are shown to carry traffic, not only to pass the engines' check.
func TestEngineEndToEnd(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	e26UseEngines(t, xray, singbox)
	// measurePing takes any answer for one, an engine's own error page
	// included, so the target counts what actually reached it.
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(204)
	}))
	defer target.Close()
	settingsMu.Lock()
	saved := appSettings
	appSettings.PingTestURL = target.URL + "/generate_204"
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	dir := t.TempDir()
	certFile, keyFile, certSHA := e26SelfSigned(t, dir, "test.local")

	// A VLESS Encryption pair from xray itself.
	var dec, enc string
	if out, err := exec.Command(xray, "vlessenc").CombinedOutput(); err == nil {
		d := regexp.MustCompile(`"decryption": "(mlkem768x25519plus\.native\.[^"]+)"`).FindSubmatch(out)
		e := regexp.MustCompile(`"encryption": "(mlkem768x25519plus\.native\.[^"]+)"`).FindSubmatch(out)
		if d != nil && e != nil {
			dec, enc = string(d[1]), string(e[1])
		}
	}

	pWS, pTLS, pKCP, pXH, pEnc, pHdr, pTrojan := e26FreePort(t), e26FreePort(t), e26FreePort(t), e26FreePort(t), e26FreePort(t), e26FreePort(t), e26FreePort(t)
	tlsSrv := map[string]interface{}{"certificates": []interface{}{map[string]interface{}{"certificateFile": certFile, "keyFile": keyFile}}}
	vlessIn := func(port int, stream map[string]interface{}, decryption string) map[string]interface{} {
		return map[string]interface{}{
			"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings":       map[string]interface{}{"clients": []interface{}{map[string]interface{}{"id": e26UUID}}, "decryption": decryption},
			"streamSettings": stream,
		}
	}
	inbounds := []interface{}{
		vlessIn(pWS, map[string]interface{}{"network": "ws", "wsSettings": map[string]interface{}{"path": "/ws"}}, "none"),
		vlessIn(pTLS, map[string]interface{}{"network": "ws", "security": "tls", "tlsSettings": tlsSrv, "wsSettings": map[string]interface{}{"path": "/ws"}}, "none"),
		vlessIn(pKCP, map[string]interface{}{"network": "kcp", "kcpSettings": map[string]interface{}{},
			"finalmask": xrayKCPFinalMask("wechat-video", "s33d", "")}, "none"),
		vlessIn(pXH, map[string]interface{}{"network": "xhttp", "xhttpSettings": map[string]interface{}{"path": "/xh", "mode": "packet-up"}}, "none"),
		vlessIn(pHdr, map[string]interface{}{"network": "tcp", "tcpSettings": map[string]interface{}{
			"header": map[string]interface{}{"type": "http", "request": map[string]interface{}{"path": []string{"/hdr"}}}}}, "none"),
		map[string]interface{}{
			"listen": "127.0.0.1", "port": pTrojan, "protocol": "trojan",
			"settings":       map[string]interface{}{"clients": []interface{}{map[string]interface{}{"password": "trpw"}}},
			"streamSettings": map[string]interface{}{"network": "tcp"},
		},
	}
	ports := []int{pWS, pTLS, pXH, pHdr, pTrojan}
	if dec != "" {
		inbounds = append(inbounds, vlessIn(pEnc, map[string]interface{}{"network": "tcp"}, dec))
		ports = append(ports, pEnc)
	}
	e26Server(t, xray, []string{"run", "-c"}, map[string]interface{}{
		"log":      map[string]interface{}{"loglevel": "warning"},
		"inbounds": inbounds,
		// xray 26's freedom blocks private destinations by default; the test's
		// target is on loopback.
		"outbounds": []interface{}{map[string]interface{}{"protocol": "freedom",
			"settings": map[string]interface{}{"finalRules": []interface{}{
				map[string]interface{}{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}},
	}, ports...)

	pH2, pQUIC, pHy, pSS := e26FreePort(t), e26FreePort(t), e26FreePort(t), e26FreePort(t)
	sbTLS := map[string]interface{}{"enabled": true, "server_name": "test.local", "certificate_path": certFile, "key_path": keyFile}
	e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, map[string]interface{}{
		"log": map[string]interface{}{"level": "warn"},
		"inbounds": []interface{}{
			map[string]interface{}{"type": "vless", "listen": "127.0.0.1", "listen_port": pH2,
				"users": []interface{}{map[string]interface{}{"uuid": e26UUID}}, "tls": sbTLS,
				"transport": map[string]interface{}{"type": "http", "path": "/h2"}},
			map[string]interface{}{"type": "vless", "listen": "127.0.0.1", "listen_port": pQUIC,
				"users": []interface{}{map[string]interface{}{"uuid": e26UUID}}, "tls": sbTLS,
				"transport": map[string]interface{}{"type": "quic"}},
			map[string]interface{}{"type": "hysteria2", "listen": "127.0.0.1", "listen_port": pHy,
				"users": []interface{}{map[string]interface{}{"password": "hy"}},
				"obfs":  map[string]interface{}{"type": "salamander", "password": "ob"},
				"tls":   map[string]interface{}{"enabled": true, "alpn": []string{"h3"}, "certificate_path": certFile, "key_path": keyFile}},
			map[string]interface{}{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": pSS,
				"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA=="},
		},
		"outbounds": []interface{}{map[string]interface{}{"type": "direct"}},
	}, pH2, pSS)

	itoa := strconv.Itoa
	u := e26UUID
	type e2e struct{ name, raw, engine string }
	cases := []e2e{
		{"vless ws (private, plain) on xray", "vless://" + u + "@127.0.0.1:" + itoa(pWS) + "?type=ws&path=%2Fws", "xray"},
		{"vless ws tls allowInsecure + ed on sing-box", "vless://" + u + "@127.0.0.1:" + itoa(pTLS) + "?type=ws&security=tls&sni=test.local&path=%2Fws%3Fed%3D2048&allowInsecure=1", "singbox"},
		{"vless ws tls allowInsecure + alpn h2 on sing-box", "vless://" + u + "@127.0.0.1:" + itoa(pTLS) + "?type=ws&security=tls&sni=test.local&path=%2Fws&alpn=h2,http/1.1&allowInsecure=1&fp=unsafe", "singbox"},
		{"vless ws tls pinned (pcs) on xray", "vless://" + u + "@127.0.0.1:" + itoa(pTLS) + "?type=ws&security=tls&sni=test.local&path=%2Fws&pcs=" + certSHA, "xray"},
		{"vless ws tls pinned, SNI from host, on xray", "vless://" + u + "@127.0.0.1:" + itoa(pTLS) + "?type=ws&security=tls&host=test.local&path=%2Fws&pcs=" + certSHA + "&vcn=test.local", "xray"},
		{"vless mKCP legacy masks on xray", "vless://" + u + "@127.0.0.1:" + itoa(pKCP) + "?type=kcp&headerType=wechat-video&seed=s33d", "xray"},
		{"vless xhttp packet-up on xray", "vless://" + u + "@127.0.0.1:" + itoa(pXH) + "?type=xhttp&path=%2Fxh&mode=packet-up", "xray"},
		{"vless tcp http disguise on xray", "vless://" + u + "@127.0.0.1:" + itoa(pHdr) + "?type=tcp&headerType=http&host=a.com&path=%2Fhdr", "xray"},
		{"vless h2 on sing-box", "vless://" + u + "@127.0.0.1:" + itoa(pH2) + "?type=http&security=tls&sni=test.local&path=%2Fh2&allowInsecure=1", "singbox"},
		{"vless quic on sing-box", "vless://" + u + "@127.0.0.1:" + itoa(pQUIC) + "?type=quic&security=tls&sni=test.local&allowInsecure=1", "singbox"},
		{"hysteria2 salamander on sing-box", "hy2://hy@127.0.0.1:" + itoa(pHy) + "?sni=test.local&insecure=1&obfs=salamander&obfs-password=ob", "singbox"},
		{"ss2022 on xray", "ss://" + base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==")) + "@127.0.0.1:" + itoa(pSS), "xray"},
		{"trojan plain (private) on xray", "trojan://trpw@127.0.0.1:" + itoa(pTrojan) + "?security=none&type=tcp", "xray"},
	}
	if enc != "" {
		cases = append(cases, e2e{"vless encryption on xray",
			"vless://" + u + "@127.0.0.1:" + itoa(pEnc) + "?type=tcp&encryption=" + url.QueryEscape(enc), "xray"})
	}
	ping := func(t *testing.T, run func(time.Duration, func(int, *http.Transport) error) error) {
		t.Helper()
		delay := int64(-1)
		before := hits.Load()
		err := run(pingTestBudget(), func(_ int, tr *http.Transport) error {
			d, e := measurePing(tr, nil)
			delay = d
			return e
		})
		if err != nil || delay < 0 {
			t.Fatalf("ping failed: %v (delay %d)", err, delay)
		}
		if hits.Load() == before {
			t.Fatal("the engine answered, but nothing reached the target through the tunnel")
		}
		t.Logf("ok, %d ms", delay)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := mustNode(t, c.raw)
			if got := engineForNode(n); got != c.engine {
				t.Fatalf("engine %s, want %s", got, c.engine)
			}
			ping(t, func(ttl time.Duration, fn func(int, *http.Transport) error) error { return withEngine(n, ttl, fn) })
		})
	}
	// What sing-box runs in xray's place on a public address, forced here onto
	// the loopback servers, where xray would carry it itself: the tcp "http"
	// disguise as sing-box's HTTP transport, and Trojan without TLS.
	for _, c := range []e2e{
		{"vless tcp http disguise via sing-box (forced)", "vless://" + u + "@127.0.0.1:" + itoa(pHdr) + "?type=tcp&headerType=http&host=a.com&path=%2Fhdr", ""},
		{"trojan plain via sing-box (forced)", "trojan://trpw@127.0.0.1:" + itoa(pTrojan) + "?security=none&type=tcp", ""},
		{"vless ws plain + ed via sing-box (forced)", "vless://" + u + "@127.0.0.1:" + itoa(pWS) + "?type=ws&path=%2Fws%3Fed%3D2048&security=false", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := mustNode(t, c.raw)
			ping(t, func(ttl time.Duration, fn func(int, *http.Transport) error) error { return withSingbox(n, ttl, fn) })
		})
	}
	// A server that is not there fails the ping on either engine. The ping
	// address here is plain http, which each engine answers itself when it
	// cannot carry the request (xray 503, sing-box 502) — that answer used to
	// count as a ping.
	dead := e26FreePort(t)
	for _, c := range []struct {
		name string
		run  func(n *Node, ttl time.Duration, fn func(int, *http.Transport) error) error
	}{
		{"dead server fails the ping on xray", withXray},
		{"dead server fails the ping on sing-box", withSingbox},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := mustNode(t, "vless://"+u+"@127.0.0.1:"+itoa(dead)+"?type=ws&path=%2Fws")
			before := hits.Load()
			delay := int64(-1)
			err := c.run(n, pingTestBudget(), func(_ int, tr *http.Transport) error {
				d, e := measurePing(tr, nil)
				delay = d
				return e
			})
			if err == nil || delay >= 0 {
				t.Fatalf("ping %d ms, err %v — want a failure", delay, err)
			}
			if hits.Load() != before {
				t.Fatal("something reached the target through a dead server")
			}
			t.Logf("failed as it should: %v", err)
		})
	}
	// And a failure says why: xray's reason came on stdout and was lost.
	t.Run("xray failure reason", func(t *testing.T) {
		n := mustNode(t, "vless://"+u+"@127.0.0.1:"+itoa(pWS)+"?type=ws&path=%2Fws")
		n.Vless.Host = "1.2.3.4" // public, without TLS: xray stops
		err := withXray(n, 10*time.Second, func(int, *http.Transport) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "prohibited") {
			t.Fatalf("err = %v, want xray's own reason", err)
		}
	})
}
