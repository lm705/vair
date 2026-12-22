package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// clashDoc is a Clash / mihomo subscription with one proxy of each kind a feed
// carries, written the way mihomo's documentation writes them, and a head of
// client settings (with URLs in it) ahead of the list, as real files have.
const clashDoc = `# a Clash subscription
mixed-port: 7890
allow-lan: false
mode: rule
dns:
  enable: true
  nameserver:
    - https://1.1.1.1/dns-query
proxies:
  - name: "ss-obfs"
    type: ss
    server: 203.0.113.1
    port: 8388
    cipher: AES-256-GCM
    password: "pw"
    plugin: obfs
    plugin-opts:
      mode: tls
      host: bing.com
  - name: ss-v2ray
    type: ss
    server: 203.0.113.1
    port: 8389
    cipher: chacha20-ietf-poly1305
    password: 123456
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      host: v2.example.com
      path: /v2
  - {name: ss-cfb, type: ss, server: 203.0.113.1, port: 8390, cipher: aes-256-cfb, password: pw}
  - name: vmess-ws
    type: vmess
    server: 203.0.113.2
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    alterId: 0
    cipher: auto
    tls: true
    skip-cert-verify: true
    servername: cdn.example.com
    network: ws
    ws-opts:
      path: /path
      headers:
        Host: cdn.example.com
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
  - name: vmess-h2
    type: vmess
    server: 203.0.113.2
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    alterId: 0
    cipher: auto
    tls: true
    network: h2
    h2-opts:
      host: [h2.example.com]
      path: /h2
  - name: vmess-http
    type: vmess
    server: 203.0.113.2
    port: 80
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    alterId: 0
    cipher: auto
    network: http
    http-opts:
      method: GET
      path: [/x]
      headers:
        Host: [a.example.com]
  - name: vmess-grpc
    type: vmess
    server: 203.0.113.2
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    alterId: 0
    cipher: auto
    tls: true
    servername: g.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: svc
  - name: vless-reality
    type: vless
    server: 203.0.113.3
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: tcp
    tls: true
    flow: xtls-rprx-vision
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: f0t9RFXG_pGhn8pfk3eo5ht1sjKXvnZSrgfvmrORpHY
      short-id: ab
  - name: vless-hu
    type: vless
    server: 203.0.113.3
    port: 80
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: ws
    ws-opts:
      path: /hu
      headers: {Host: hu.example.com}
      v2ray-http-upgrade: true
  - name: vless-xhttp
    type: vless
    server: 203.0.113.3
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    servername: x.example.com
    network: xhttp
    xhttp-opts:
      path: /xh
      mode: packet-up
  - name: trojan-ws
    type: trojan
    server: 203.0.113.4
    port: 443
    password: trpw
    sni: t.example.com
    skip-cert-verify: true
    alpn: [h2, http/1.1]
    network: ws
    ws-opts: {path: /tw}
  - name: trojan-grpc
    type: trojan
    server: 203.0.113.4
    port: 443
    password: trpw
    sni: t.example.com
    network: grpc
    grpc-opts: {grpc-service-name: tg}
  - name: hy2
    type: hysteria2
    server: 203.0.113.5
    port: 443
    ports: 443-8443
    password: hypw
    up: "30 Mbps"
    down: "1 Gbps"
    obfs: salamander
    obfs-password: obpw
    sni: hy.example.com
    skip-cert-verify: true
  - name: tuic5
    type: tuic
    server: 203.0.113.6
    port: 10443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    password: tupw
    alpn: [h3]
    congestion-controller: bbr
    udp-relay-mode: native
    sni: tu.example.com
  - name: wg
    type: wireguard
    server: 162.159.192.1
    port: 2408
    ip: 172.16.0.2
    ipv6: fd01:5ca1:ab1e:80fa::1
    private-key: eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=
    public-key: bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
    reserved: U4An
    mtu: 1280
  - name: socks-tls
    type: socks5
    server: 203.0.113.7
    port: 1080
    username: u
    password: p
    tls: true
    skip-cert-verify: true
  - {name: http-plain, type: http, server: 203.0.113.7, port: 8080}
  # What nothing here runs: skipped, and counted.
  - {name: ssr1, type: ssr, server: 203.0.113.8, port: 443, cipher: rc4-md5, password: p, protocol: origin, obfs: plain}
  - {name: snell1, type: snell, server: 203.0.113.8, port: 44046, psk: p}
  - {name: tuic4, type: tuic, server: 203.0.113.8, port: 443, token: tk}
  - {name: odd, type: vmess, server: 203.0.113.8, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, network: kcp}
proxy-groups:
  - {name: auto, type: url-test, proxies: [ss-obfs, vmess-ws], url: "https://www.gstatic.com/generate_204"}
rules:
  - MATCH,auto
`

func clashLinks(t *testing.T) map[string]*Node {
	t.Helper()
	links, ok := clashConfigsInText(clashDoc)
	if !ok {
		t.Fatal("not read as a Clash document")
	}
	byName := map[string]*Node{}
	for _, l := range links {
		n := mustNode(t, l)
		if _, dup := byName[n.Name]; dup {
			t.Fatalf("two links named %q", n.Name)
		}
		byName[n.Name] = n
	}
	return byName
}

func TestClashProxiesBecomeLinks(t *testing.T) {
	n := clashLinks(t)
	if len(n) != 17 {
		names := make([]string, 0, len(n))
		for k := range n {
			names = append(names, k)
		}
		t.Fatalf("%d links, want 17: %v", len(n), names)
	}
	for _, skipped := range []string{"ssr1", "snell1", "tuic4", "odd"} {
		if _, has := n[skipped]; has {
			t.Errorf("%s should have been skipped", skipped)
		}
	}

	if p := n["ss-obfs"].SS; p.Method != "aes-256-gcm" || p.PluginName != "obfs-local" || p.PluginOpts != "obfs=tls;obfs-host=bing.com" {
		t.Errorf("ss obfs: %+v", p)
	}
	if p := n["ss-v2ray"].SS; p.Password != "123456" || p.PluginName != "v2ray-plugin" || p.PluginOpts != "mode=websocket;tls;host=v2.example.com;path=/v2" {
		t.Errorf("ss v2ray-plugin: %+v", p)
	}
	if e := engineForNode(n["ss-cfb"]); e != "singbox" {
		t.Errorf("ss aes-256-cfb on %s, want sing-box", e)
	}

	vm := n["vmess-ws"].Vmess
	if vm.Network != "ws" || vm.Path != "/path?ed=2048" || vm.Host2 != "cdn.example.com" || vm.SNI != "cdn.example.com" || !vm.AllowInsecure || vm.Security != "tls" {
		t.Errorf("vmess ws: %+v", vm.StreamParams)
	}
	if vm := n["vmess-h2"].Vmess; streamNetwork(vm.Network) != "h2" || vm.Path != "/h2" || vm.Host2 != "h2.example.com" {
		t.Errorf("vmess h2: %+v", vm.StreamParams)
	}
	if vm := n["vmess-http"].Vmess; vm.Network != "tcp" || vm.HeaderType != "http" || vm.Path != "/x" || vm.Host2 != "a.example.com" {
		t.Errorf("vmess tcp http: %+v", vm.StreamParams)
	}
	if vm := n["vmess-grpc"].Vmess; vm.Network != "grpc" || vm.ServiceName != "svc" || vm.SNI != "g.example.com" {
		t.Errorf("vmess grpc: %+v", vm.StreamParams)
	}

	vl := n["vless-reality"].Vless
	if vl.Security != "reality" || vl.PublicKey == "" || vl.ShortID != "ab" || vl.Flow != "xtls-rprx-vision" || vl.SNI != "www.microsoft.com" || vl.Fingerprint != "chrome" {
		t.Errorf("vless reality: %+v flow %q", vl.StreamParams, vl.Flow)
	}
	if vl := n["vless-hu"].Vless; vl.Network != "httpupgrade" || vl.Path != "/hu" || vl.Host2 != "hu.example.com" || vl.Security != "none" {
		t.Errorf("vless httpupgrade: %+v", vl.StreamParams)
	}
	if vl := n["vless-xhttp"].Vless; vl.Network != "xhttp" || vl.Mode != "packet-up" || vl.Path != "/xh" {
		t.Errorf("vless xhttp: %+v", vl.StreamParams)
	}

	tr := n["trojan-ws"].Trojan
	if tr.Security != "tls" || tr.SNI != "t.example.com" || !tr.AllowInsecure || tr.ALPN != "h2,http/1.1" || tr.Path != "/tw" {
		t.Errorf("trojan ws: %+v", tr.StreamParams)
	}
	if tr := n["trojan-grpc"].Trojan; tr.Network != "grpc" || tr.ServiceName != "tg" {
		t.Errorf("trojan grpc: %+v", tr.StreamParams)
	}

	hy := n["hy2"]
	if p := hy.Hysteria2; p.Password != "hypw" || p.ObfsType != "salamander" || p.ObfsPassword != "obpw" || !p.Insecure || p.SNI != "hy.example.com" {
		t.Errorf("hysteria2: %+v", p)
	}
	if q := linkQuery(hy.Raw); q["mport"] != "443-8443" || q["up"] != "30" || q["down"] != "1000" {
		t.Errorf("hysteria2 ports/bandwidth: %v", q)
	}
	if p := n["tuic5"].TUIC; p.Password != "tupw" || p.CongestionControl != "bbr" || p.UDPRelayMode != "native" || p.ALPN != "h3" {
		t.Errorf("tuic: %+v", p)
	}
	wg := n["wg"].WireGuard
	if strings.Join(wg.Addresses, ",") != "172.16.0.2/32,fd01:5ca1:ab1e:80fa::1/128" || e26ToJSON(wg.Reserved) != "[83,128,39]" || wg.MTU != 1280 {
		t.Errorf("wireguard: addresses %v reserved %v mtu %d", wg.Addresses, wg.Reserved, wg.MTU)
	}
	if p := n["socks-tls"].Proxy; !p.TLS || !p.AllowInsecure || p.User != "u" || p.Password != "p" {
		t.Errorf("socks5: %+v", p)
	}
	// sing-box's socks outbound has no TLS: SOCKS5 behind TLS stays on xray,
	// even when it asks for no certificate check.
	if e := engineForNode(n["socks-tls"]); e != "xray" || singboxOutboundForNode(n["socks-tls"]) != nil {
		t.Errorf("socks5 over TLS on %s", e)
	}
	if p := n["http-plain"].Proxy; p.Kind != KindHTTP || p.TLS {
		t.Errorf("http: %+v", p)
	}
}

func TestClashBandwidth(t *testing.T) {
	for in, want := range map[interface{}]string{
		"30 Mbps": "30", "1 Gbps": "1000", "500 Kbps": "1", 100: "100", "2.5 Gbps": "2500", "": "", "fast": "",
	} {
		if got := clashMbps(in); got != want {
			t.Errorf("clashMbps(%v) = %q, want %q", in, got, want)
		}
	}
}

// Only a document whose top level has a "proxies:" list is Clash. A list of
// links that mentions the word stays a list of links.
func TestClashOnlyForClashDocuments(t *testing.T) {
	for _, s := range []string{
		"vless://" + e26UUID + "@1.2.3.4:443?type=tcp#proxies: 1\nvless://" + e26UUID + "@1.2.3.5:443#x",
		"  proxies:\n  - {name: a, type: ss}", // not at the top level
		"",
	} {
		if _, ok := clashConfigsInText(s); ok {
			t.Errorf("read as Clash: %q", s)
		}
	}
	// A Clash document with nothing usable in it is still one: no links, and
	// nothing read from its lines either.
	links, ok := clashConfigsInText("proxies:\n  - {name: s, type: snell, server: a.example.com, port: 1}\n")
	if !ok || len(links) != 0 {
		t.Errorf("snell-only document: %v %v", links, ok)
	}
}

// Every way configurations arrive reads a Clash document: a paste, a file,
// a subscription address.
func TestClashThroughEveryImport(t *testing.T) {
	if got := len(parseConfigLines(clashDoc)); got != 17 {
		t.Errorf("paste: %d configs, want 17", got)
	}
	dir := t.TempDir()
	for _, name := range []string{"sub.yaml", "sub.txt"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(clashDoc), 0o600); err != nil {
			t.Fatal(err)
		}
		entries, err := parseConfigFile(path)
		if err != nil || len(entries) != 17 {
			t.Errorf("file %s: %d configs, %v — want 17", name, len(entries), err)
		}
	}
	// A list of links in a file stays one, read a line at a time.
	path := filepath.Join(dir, "links.txt")
	os.WriteFile(path, []byte("vless://"+e26UUID+"@1.2.3.4:443?type=tcp#a\ntrojan://pw@1.2.3.4:443#b\n"), 0o600)
	if entries, _ := parseConfigFile(path); len(entries) != 2 {
		t.Errorf("links file: %d configs, want 2", len(entries))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/yaml")
		w.Write([]byte(clashDoc))
	}))
	defer srv.Close()
	lines, _, err := fetchURLMeta(srv.URL + "/clash")
	if err != nil || len(lines) != 17 {
		t.Errorf("subscription: %d links, %v — want 17", len(lines), err)
	}
}

// The links a Clash document becomes are ones the engines accept.
func TestClashLinksPassTheEngines(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	for name, n := range clashLinks(t) {
		if r := nodeUnsupportedReason(n); r != "" {
			t.Errorf("%s: unsupported: %s", name, r)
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
			t.Errorf("%s: no %s config", name, engine)
			continue
		}
		if msg := e26Check(t, engine, bin, cfg); msg != "" {
			t.Errorf("%s: %s rejects it: %s\n  %s", name, engine, msg, n.Raw)
		}
	}
}
