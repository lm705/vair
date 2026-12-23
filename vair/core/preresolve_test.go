package core

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"vair/internal/link"
)

// The server's name is replaced with its address before an engine sees the
// configuration, and a link without host= leaves the Host header to the name: a
// CDN was asked for "Host: 203.0.113.9".
func TestTheHostHeaderKeepsTheServersName(t *testing.T) {
	staticHostsForTest(t, map[string]string{"cdn.example.com": "203.0.113.9"})
	const id = "11111111-1111-1111-1111-111111111111"
	for _, tc := range []struct{ query, want string }{
		{"type=ws&path=/a", "cdn.example.com"},
		{"type=httpupgrade&path=/a", "cdn.example.com"},
		{"type=xhttp&path=/a", "cdn.example.com"},
		{"type=ws&path=/a&host=front.example.net", "front.example.net"},
		// With TLS xray takes the TLS name; sing-box is told the same.
		{"type=ws&path=/a&security=tls", "cdn.example.com"},
		{"type=ws&path=/a&security=tls&sni=sni.example.net", "sni.example.net"},
		// sni= says nothing without TLS.
		{"type=ws&path=/a&sni=sni.example.net", "cdn.example.com"},
		{"type=grpc&serviceName=s", ""},
		{"type=tcp", ""},
	} {
		n, err := link.ParseNode("vless://" + id + "@cdn.example.com:80?" + tc.query + "#x")
		if err != nil {
			t.Fatal(err)
		}
		if err := preResolveHost(n); err != nil {
			t.Fatal(err)
		}
		if n.Host != "203.0.113.9" || n.Stream().Host2 != tc.want {
			t.Errorf("%s: dials %s with Host %q, want %q", tc.query, n.Host, n.Stream().Host2, tc.want)
		}
	}
	// A server given by its address has no name to send.
	n, _ := link.ParseNode("vless://" + id + "@203.0.113.9:80?type=ws&path=/a#x")
	if err := preResolveHost(n); err != nil || n.Stream().Host2 != "" {
		t.Errorf("Host %q, %v", n.Stream().Host2, err)
	}
}

// The same for a configuration given as an engine's JSON.
func TestTheHostHeaderOfAJSONConfiguration(t *testing.T) {
	staticHostsForTest(t, map[string]string{"cdn.example.com": "203.0.113.9"})
	xray := func(stream string) string {
		return `{"protocol":"vless","settings":{"vnext":[{"address":"cdn.example.com","port":80,"users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}]}]},"streamSettings":` + stream + `}`
	}
	singbox := func(transport string) string {
		return `{"type":"vless","server":"cdn.example.com","server_port":80,"uuid":"11111111-1111-1111-1111-111111111111","transport":` + transport + `}`
	}
	for _, tc := range []struct{ outbound, want string }{
		{xray(`{"network":"ws"}`), `"host":"cdn.example.com"`},
		{xray(`{"network":"ws","wsSettings":{"headers":{"host":"front.example.net"}}}`), ""},
		{xray(`{"network":"httpupgrade","httpupgradeSettings":{"path":"/"}}`), `"host":"cdn.example.com"`},
		{xray(`{"network":"splithttp","splithttpSettings":{"path":"/"}}`), `"splithttpSettings":{"host":"cdn.example.com"`},
		{xray(`{"network":"grpc"}`), ""},
		{singbox(`{"type":"ws"}`), `"headers":{"Host":"cdn.example.com"}`},
		{singbox(`{"type":"httpupgrade","host":"front.example.net"}`), ""},
		{singbox(`{"type":"http"}`), `"host":["cdn.example.com"]`},
	} {
		n, err := link.ParseNode("vair-json://" + base64.RawURLEncoding.EncodeToString([]byte(tc.outbound)) + "#x")
		if err != nil {
			t.Fatalf("%s: %v", tc.outbound, err)
		}
		if err := preResolveHost(n); err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(n.JSON.Outbound)
		if n.Host != "203.0.113.9" {
			t.Errorf("dials %s", n.Host)
		}
		if tc.want == "" && strings.Contains(string(out), "cdn.example.com") {
			t.Errorf("%s: became %s", tc.outbound, out)
		}
		if !strings.Contains(string(out), tc.want) {
			t.Errorf("%s: became %s, want %s in it", tc.outbound, out, tc.want)
		}
	}
}
