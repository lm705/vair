package core

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"vair/internal/enginecfg"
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

// No server's name is left for an engine to look up: it would ask the system's
// DNS, the provider's as a rule, which server this machine is about to use.
// Every kind of link there is.
func TestNoServerNameIsLeftToAnEngine(t *testing.T) {
	const host, ip = "srv.example.com", "203.0.113.9"
	staticHostsForTest(t, map[string]string{host: ip, "down.example.com": "203.0.113.10"})
	const id = "11111111-1111-1111-1111-111111111111"
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	jsonLink := func(s string) string {
		return "vair-json://" + base64.RawURLEncoding.EncodeToString([]byte(s)) + "#x"
	}
	download := url.QueryEscape(`{"downloadSettings":{"address":"down.example.com","port":443,"network":"xhttp","security":"tls","xhttpSettings":{"path":"/"}}}`)
	links := []string{
		"vless://" + id + "@" + host + ":443?security=tls#x",
		"vless://" + id + "@" + host + ":443?security=tls&type=xhttp&path=/&extra=" + download + "#x",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"x","add":"`+host+`","port":"443","id":"`+id+`","net":"tcp","tls":"tls"}`)),
		"trojan://p@" + host + ":443#x",
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:p")) + "@" + host + ":443#x",
		"hysteria2://p@" + host + ":443#x",
		"hysteria://" + host + ":443?auth=p&upmbps=10&downmbps=10#x",
		"tuic://" + id + ":p@" + host + ":443#x",
		"anytls://p@" + host + ":443#x",
		"wireguard://" + url.QueryEscape(key) + "@" + host + ":51820?publickey=" + url.QueryEscape(key) + "&address=10.0.0.2/32#x",
		"socks5://u:p@" + host + ":1080#x",
		"http://u:p@" + host + ":8080#x",
		"https://u:p@" + host + ":443#x",
		jsonLink(`{"protocol":"wireguard","settings":{"secretKey":"` + key + `","peers":[{"endpoint":"` + host + `:51820","publicKey":"` + key + `"}]}}`),
		jsonLink(`{"protocol":"vless","settings":{"address":"` + host + `","port":443,"id":"` + id + `","encryption":"none"},"streamSettings":{"network":"xhttp","xhttpSettings":{"extra":{"DownloadSettings":{"Address":"down.example.com","port":443}}}}}`),
		jsonLink(`{"type":"trojan","server":"` + host + `","server_port":443,"password":"p","tls":{"enabled":true}}`),
	}
	seen := map[link.NodeKind]bool{}
	for _, raw := range links {
		n, err := link.ParseNode(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		seen[n.Kind] = true
		if err := preResolveHost(n); err != nil {
			t.Fatalf("%s: %v", n.Kind, err)
		}
		if n.Host != ip {
			t.Errorf("%s: the node dials %q", n.Kind, n.Host)
		}
		cfg := proxySession("xray").Xray([]*link.Node{n}, 10001, 10002)
		if enginecfg.EngineForNode(n) == "singbox" {
			cfg = proxySession("singbox").SingboxProxy([]*link.Node{n}, 10001, 10002)
		}
		for _, where := range dialledNames(cfg["outbounds"], "") {
			t.Errorf("%s: a name is left to the engine: %s", n.Kind, where)
		}
		for _, where := range dialledNames(cfg["endpoints"], "") {
			t.Errorf("%s: a name is left to the engine: %s", n.Kind, where)
		}
	}
	// A protocol added later has to be in the list above.
	files, _ := filepath.Glob("../internal/link/*.go")
	kinds := regexp.MustCompile(`Kind\w+\s+NodeKind = "(\w+)"`)
	found := 0
	for _, f := range files {
		src, _ := os.ReadFile(f)
		for _, m := range kinds.FindAllStringSubmatch(string(src), -1) {
			if found++; !seen[link.NodeKind(m[1])] {
				t.Errorf("no link of the kind %q here", m[1])
			}
		}
	}
	if found < 12 {
		t.Errorf("%d kinds found in the source", found)
	}
}

// dialledNames are the fields of an engine's outbounds that say what to dial
// and hold a name rather than an address.
func dialledNames(v interface{}, path string) (out []string) {
	switch v := v.(type) {
	case map[string]interface{}:
		for k, x := range v {
			at := path + "." + k
			s, isString := x.(string)
			switch strings.ToLower(k) {
			case "address", "server", "endpoint":
				if host, _, err := net.SplitHostPort(s); err == nil {
					s = host
				}
				if isString && s != "" && net.ParseIP(s) == nil {
					out = append(out, at+" = "+s)
				}
			}
			out = append(out, dialledNames(x, at)...)
		}
	case []interface{}:
		for _, x := range v {
			out = append(out, dialledNames(x, path)...)
		}
	}
	return out
}

// The download half of an xhttp connection is a server like the other: its name
// stays in the handshake, and both addresses are kept out of the tunnel that
// xray's own connections would otherwise loop into.
func TestTheDownloadHalfHasAServerOfItsOwn(t *testing.T) {
	staticHostsForTest(t, map[string]string{"srv.example.com": "203.0.113.9", "down.example.com": "203.0.113.10"})
	node := func(download string) *link.Node {
		n, err := link.ParseNode("vless://11111111-1111-1111-1111-111111111111@srv.example.com:443?security=tls&type=xhttp&path=/&extra=" + url.QueryEscape(download) + "#x")
		if err != nil {
			t.Fatal(err)
		}
		if err := preResolveHost(n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, tc := range []struct{ security, want string }{
		{`"security":"tls"`, `"tlsSettings":{"serverName":"down.example.com"}`},
		{`"security":"tls","tlsSettings":{"serverName":"front.example.net"}`, `"tlsSettings":{"serverName":"front.example.net"}`},
		{`"security":"none"`, `"xhttpSettings":{"host":"down.example.com"}`},
	} {
		n := node(`{"downloadSettings":{"address":"down.example.com","port":443,"network":"xhttp",` + tc.security + `}}`)
		if !strings.Contains(n.Vless.Extra, `"address":"203.0.113.10"`) || !strings.Contains(n.Vless.Extra, tc.want) {
			t.Errorf("%s: became %s", tc.security, n.Vless.Extra)
		}
		if got := strings.Join(n.Dials(), " "); got != "203.0.113.9 203.0.113.10" {
			t.Errorf("the node dials %s", got)
		}
		cfg, _ := json.Marshal(tunSession().HybridTUN([]*link.Node{n}, "vair-1", 10001)["route"])
		if want := `"ip_cidr":["203.0.113.9/32","203.0.113.10/32"],"outbound":"direct"`; !strings.Contains(string(cfg), want) {
			t.Errorf("the tunnel's rules have no %s", want)
		}
		shared := tunSession()
		shared.KeepInTunnel()
		tun, _ := json.Marshal(shared.HybridTUN([]*link.Node{n}, "vair-1", 10001)["inbounds"])
		if want := `"route_exclude_address":["203.0.113.9/32","203.0.113.10/32",`; !strings.Contains(string(tun), want) {
			t.Errorf("the routes of a shared machine's tunnel have no %s", want)
		}
	}
	if n := node(`{"xPaddingBytes":"100-1000"}`); len(n.Dials()) != 1 {
		t.Errorf("a node without a download half dials %v", n.Dials())
	}
}

func TestECHKeysAreAskedForEncrypted(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings
	appSettings.BootstrapDNS, appSettings.BootstrapStrict = "9.9.9.9", false
	settingsMu.Unlock()
	was := bootstrapUnreachableUntil.Load()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = prev
		settingsMu.Unlock()
		bootstrapUnreachableUntil.Store(was)
	})
	bootstrapUnreachableUntil.Store(time.Time{})
	const quad9 = "https://9.9.9.9:443/dns-query"
	for v, want := range map[string]string{
		"example.com+udp://77.88.8.8":               "example.com+" + quad9,
		"udp://77.88.8.8":                           quad9,
		"example.com+https://dns.example/dns-query": "example.com+" + quad9,
		"example.com+h2c://192.0.2.1/dns-query":     "example.com+" + quad9,
		"example.com+https://1.1.1.1/dns-query":     "example.com+https://1.1.1.1/dns-query",
		"example.com+udp://127.0.0.1":               "example.com+udp://127.0.0.1",
		"example.com+https://[2001:db8::1]/q":       "example.com+" + quad9, // IPv6 is blocked
		"example.com+https://[fd00::1]/q":           "example.com+https://[fd00::1]/q",
		"AEX+DQBB/w==":                              "AEX+DQBB/w==",
	} {
		if got := privateECH(v); got != want {
			t.Errorf("%s: %s, want %s", v, got, want)
		}
	}
	// The Bootstrap DNS does not answer here, and the user has not said "only it".
	bootstrapUnreachableUntil.Store(time.Now().Add(time.Minute))
	if got := privateECH("example.com+https://dns.example/dns-query"); !strings.Contains(got, "dns.example") {
		t.Errorf("asked of a resolver that is not there: %s", got)
	}
}

// A proxy in the local network has a name no public resolver knows, and none
// should hear.
func TestLocalNamesStayWithTheSystem(t *testing.T) {
	for name, want := range map[string]bool{
		"localhost": true, "proxy": true, "nas.lan": true, "Nas.Local.": true, "a.localhost": true,
		"example.com": false, "lan.example.com": false, "mylan": true, "a.mylan": false,
	} {
		if got := enginecfg.LocalName(name); got != want {
			t.Errorf("LocalName(%q) = %v", name, got)
		}
	}
	n, _ := link.ParseNode("socks5://localhost:1080#x")
	if err := preResolveHost(n); err != nil || !net.ParseIP(n.Host).IsLoopback() {
		t.Errorf("localhost: %q, %v", n.Host, err)
	}
}
