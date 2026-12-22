package link

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

const (
	uuid    = "b1a0ca85-1e1c-4b7a-9c3e-2f5d6a7b8c9d"
	e26UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
)

// A key from the WireGuard test vectors: valid base64, 32 bytes, and not
// anybody's real key.
const (
	wgPriv = "aFq3ZBhTDbMwEQOgKdN0N6dxpjBFVCVKMwJVJvHhVGM="
	wgPub  = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
)

func mustNode(t *testing.T, raw string) *Node {
	t.Helper()
	n, err := ParseNode(raw)
	if err != nil {
		t.Fatalf("parse %.20s: %v", raw, err)
	}
	return n
}

func e26VmessLink(m map[string]interface{}) string {
	b, _ := json.Marshal(m)
	return "vmess://" + base64.StdEncoding.EncodeToString(b)
}

func linkFor(t *testing.T, text string) string {
	t.Helper()
	links, ok := JSONConfigsInText(text)
	if !ok || len(links) != 1 {
		t.Fatalf("want one link, got ok=%v %d", ok, len(links))
	}
	return links[0]
}
