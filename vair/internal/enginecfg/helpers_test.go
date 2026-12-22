package enginecfg

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"vair/internal/link"
)

const (
	e26UUID       = "b831381d-6324-4d53-ad4f-8cda48b30811"
	wgPriv        = "aFq3ZBhTDbMwEQOgKdN0N6dxpjBFVCVKMwJVJvHhVGM="
	rawVless      = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&pbk=iWiQ0JyYhl_yzWSbIh4L4wOiiXBOhNVMhWmgtDvF1jo&sid=6e3e0d3abe3e78a4&sni=example.com&fp=chrome&type=tcp#V"
	rawHy2        = "hysteria2://secret@5.6.7.8:443?sni=example.org#H"
	rawWG         = "wireguard://" + wgPriv + "@162.159.195.230:1843#W"
	insecureVless = "vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443?security=tls&sni=dpi.test&type=tcp&encryption=none&allowInsecure=1#insecure"
)

func mustNode(t *testing.T, raw string) *link.Node {
	t.Helper()
	n, err := link.ParseNode(raw)
	if err != nil {
		t.Fatalf("parse %.20s: %v", raw, err)
	}
	return n
}

func e26VmessLink(m map[string]interface{}) string {
	b, _ := json.Marshal(m)
	return "vmess://" + base64.StdEncoding.EncodeToString(b)
}

func e26ToJSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}
