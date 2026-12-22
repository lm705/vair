package link

import (
	"encoding/base64"
	"testing"
)

// b64JSON encodes a vmess link body the way exporters do.
func b64JSON(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// sameKey asserts two URLs canonicalise to ONE dedup key (they are the same
// server written differently).
func sameKey(t *testing.T, why, a, b string) {
	t.Helper()
	ka, kb := DedupKey(a), DedupKey(b)
	if ka != kb {
		t.Errorf("%s: expected SAME key\n  a=%s\n  b=%s\n  ka=%q\n  kb=%q", why, a, b, ka, kb)
	}
}

// diffKey asserts two URLs stay distinct (merging them would hide a config the
// user may need).
func diffKey(t *testing.T, why, a, b string) {
	t.Helper()
	if DedupKey(a) == DedupKey(b) {
		t.Errorf("%s: expected DIFFERENT keys, both hashed to %q\n  a=%s\n  b=%s", why, DedupKey(a), a, b)
	}
}

func TestDedupCanonicalMerges(t *testing.T) {
	// Query-parameter ORDER — the case the old body-based key missed.
	sameKey(t, "param order",
		"vless://"+uuid+"@example.com:443?type=ws&security=tls&path=%2Fws&sni=a.com",
		"vless://"+uuid+"@example.com:443?sni=a.com&path=%2Fws&security=tls&type=ws")

	// type=raw and type=tcp are the same RAW/TCP transport in xray.
	sameKey(t, "raw == tcp",
		"vless://"+uuid+"@example.com:443?type=raw&security=tls",
		"vless://"+uuid+"@example.com:443?type=tcp&security=tls")

	// An omitted transport means tcp; an omitted security means none.
	sameKey(t, "omitted type == tcp",
		"vless://"+uuid+"@example.com:443?security=tls",
		"vless://"+uuid+"@example.com:443?type=tcp&security=tls")
	sameKey(t, "omitted security == none",
		"vless://"+uuid+"@example.com:443?type=ws",
		"vless://"+uuid+"@example.com:443?type=ws&security=none")

	// Other transport aliases.
	sameKey(t, "h2 == http",
		"vless://"+uuid+"@example.com:443?type=h2&security=tls",
		"vless://"+uuid+"@example.com:443?type=http&security=tls")
	sameKey(t, "websocket == ws",
		"vless://"+uuid+"@example.com:443?type=websocket&security=tls",
		"vless://"+uuid+"@example.com:443?type=ws&security=tls")
	sameKey(t, "splithttp == xhttp",
		"vless://"+uuid+"@example.com:443?type=splithttp&security=tls",
		"vless://"+uuid+"@example.com:443?type=xhttp&security=tls")

	// Case: host and UUID are case-insensitive.
	sameKey(t, "host/uuid case",
		"vless://"+uuid+"@Example.COM:443?type=ws&security=tls",
		"vless://"+uuid+"@example.com:443?type=ws&security=tls")

	// The name fragment never takes part.
	sameKey(t, "name fragment ignored",
		"vless://"+uuid+"@example.com:443?type=ws&security=tls#Germany-01",
		"vless://"+uuid+"@example.com:443?type=ws&security=tls#🇳🇱 NL")

	// "" and "/" are the same default ws path.
	sameKey(t, "empty ws path == /",
		"vless://"+uuid+"@example.com:443?type=ws&security=tls",
		"vless://"+uuid+"@example.com:443?type=ws&security=tls&path=%2F")

	// ALPN written in a different order is the same protocol set.
	sameKey(t, "alpn order",
		"vless://"+uuid+"@example.com:443?type=ws&security=tls&alpn=h2%2Chttp%2F1.1",
		"vless://"+uuid+"@example.com:443?type=ws&security=tls&alpn=http%2F1.1%2Ch2")

	// Shadowsocks: the method name is case-insensitive.
	sameKey(t, "ss method case",
		"ss://AES-256-GCM:pass@example.com:8388",
		"ss://aes-256-gcm:pass@example.com:8388")
}

func TestDedupKeepsDistinct(t *testing.T) {
	base := "vless://" + uuid + "@example.com:443?type=ws&security=tls"

	diffKey(t, "different host", base, "vless://"+uuid+"@other.com:443?type=ws&security=tls")
	diffKey(t, "different port", base, "vless://"+uuid+"@example.com:8443?type=ws&security=tls")
	diffKey(t, "different uuid", base,
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls")
	diffKey(t, "different transport", base, "vless://"+uuid+"@example.com:443?type=grpc&security=tls")
	diffKey(t, "different path", base, "vless://"+uuid+"@example.com:443?type=ws&security=tls&path=%2Fapi")
	diffKey(t, "different sni", base, base+"&sni=a.com")

	// reality is NOT tls — different handshake, must stay separate.
	diffKey(t, "reality vs tls",
		"vless://"+uuid+"@example.com:443?type=tcp&security=tls",
		"vless://"+uuid+"@example.com:443?type=tcp&security=reality&pbk=abc&fp=chrome")

	// flow changes how the connection is made.
	diffKey(t, "flow differs",
		"vless://"+uuid+"@example.com:443?type=tcp&security=tls",
		"vless://"+uuid+"@example.com:443?type=tcp&security=tls&flow=xtls-rprx-vision")

	// Different protocols on the same endpoint.
	diffKey(t, "vless vs trojan",
		"vless://"+uuid+"@example.com:443?type=tcp&security=tls",
		"trojan://"+uuid+"@example.com:443?type=tcp&security=tls")

	// Shadowsocks passwords are case-sensitive.
	diffKey(t, "ss password case",
		"ss://aes-256-gcm:Pass@example.com:8388",
		"ss://aes-256-gcm:pass@example.com:8388")
}

// A vmess link is base64-encoded JSON: the same server re-exported with the JSON
// keys in another order (and an int vs string port) must dedupe to one entry.
func TestDedupVmessJSONOrder(t *testing.T) {
	a := "vmess://" + b64JSON(`{"v":"2","ps":"A","add":"example.com","port":443,"id":"`+uuid+`","aid":0,"net":"ws","type":"none","host":"h.com","path":"/p","tls":"tls"}`)
	b := "vmess://" + b64JSON(`{"path":"/p","tls":"tls","host":"h.com","type":"none","net":"ws","aid":"0","id":"`+uuid+`","port":"443","add":"example.com","ps":"B different name","v":"2"}`)
	sameKey(t, "vmess json key order + int/string port", a, b)
}

// Unparseable input must fall back to the exact body — never merged blindly.
func TestDedupUnparseableFallsBack(t *testing.T) {
	diffKey(t, "garbage stays distinct", "not-a-url-one", "not-a-url-two")
	sameKey(t, "same garbage, different name", "garbage://x#one", "garbage://x#two")
}

// Removing "the duplicates of this one" has to use the same idea of sameness the
// table's hide-duplicates uses, or the two disagree about what a duplicate is
// and the button leaves rows the user was told were copies.
func TestDeleteDuplicatesOfUsesTheDedupIdentity(t *testing.T) {
	const base = "vless://u@example.com:443?type=ws&security=tls&sni=a.example&path=%2Fx"
	same := []string{
		base + "#one",
		// The same server: parameters reordered, the name changed.
		"vless://u@example.com:443?security=tls&path=%2Fx&type=ws&sni=a.example#two",
	}
	other := "vless://u@example.com:443?type=ws&security=tls&sni=b.example&path=%2Fx#three"

	keys := map[string]int{}
	for _, r := range append(append([]string{}, same...), other) {
		keys[DedupKey(r)]++
	}
	if len(keys) != 2 {
		t.Fatalf("dedupKey produced %d identities, want 2 (the pair and the odd one)", len(keys))
	}
	if DedupKey(same[0]) != DedupKey(same[1]) {
		t.Error("a reordered, renamed copy is a different server to dedupKey")
	}
	if DedupKey(same[0]) == DedupKey(other) {
		t.Error("a different SNI is the same server to dedupKey")
	}
}

// Links that reach a server differently are not duplicates of each other;
// a default written out is not a difference.
func TestDedupKeySeesTheTransport(t *testing.T) {
	const vless = "vless://" + uuid + "@example.com:443?security=tls&"
	differ := [][2]string{
		{vless + "type=tcp&headerType=http", vless + "type=tcp"},
		{vless + "type=grpc&mode=multi", vless + "type=grpc"},
		{vless + "type=xhttp&mode=packet-up", vless + "type=xhttp"},
		{vless + "type=kcp&seed=a", vless + "type=kcp&seed=b"},
		{"hysteria2://pw@example.com:443?mport=20000-30000", "hysteria2://pw@example.com:443"},
		{"hysteria://example.com:443?auth=a&mport=20000-30000", "hysteria://example.com:443?auth=a"},
	}
	for _, p := range differ {
		if DedupKey(p[0]) == DedupKey(p[1]) {
			t.Errorf("one server: %s and %s", p[0], p[1])
		}
	}
	same := [][2]string{
		{vless + "type=tcp&headerType=none", vless + "type=raw"},
		{vless + "type=grpc&mode=gun", vless + "type=grpc"},
		{vless + "type=xhttp&mode=auto", vless + "type=xhttp"},
	}
	for _, p := range same {
		if DedupKey(p[0]) != DedupKey(p[1]) {
			t.Errorf("two servers: %s and %s", p[0], p[1])
		}
	}
}
