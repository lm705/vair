package link

import "testing"

// What a connection to a server of each kind opens with.
func TestHandshake(t *testing.T) {
	const id = "11111111-2222-3333-4444-555555555555"
	js := func(ob string) string {
		links, ok := JSONConfigsInText(ob)
		if !ok || len(links) != 1 {
			t.Fatalf("not one configuration: %s", ob)
		}
		return links[0]
	}
	xray := func(proto, settings, stream string) string {
		return js(`{"protocol":"` + proto + `","settings":` + settings + `,"streamSettings":` + stream + `}`)
	}
	vnext := `{"vnext":[{"address":"192.0.2.1","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]}`
	tls := func(sni string) Handshake { return Handshake{Kind: TLSHandshake, SNI: sni} }
	quic := Handshake{Kind: QUICHandshake}
	none := Handshake{}
	vless := "vless://" + id + "@192.0.2.1:443?encryption=none&"
	for name, c := range map[string]struct {
		raw  string
		want Handshake
	}{
		"reality":                {vless + "security=reality&sni=a.example&pbk=AAAA&type=tcp", tls("a.example")},
		"tls named by its host":  {vless + "security=tls&type=ws&host=cdn.example", tls("cdn.example")},
		"no tls":                 {vless + "security=none&type=ws", none},
		"trojan":                 {"trojan://pw@192.0.2.1:443?sni=a.example", tls("a.example")},
		"tls inside mkcp":        {vless + "security=tls&sni=a.example&type=kcp", none},
		"the quic transport":     {vless + "security=tls&sni=a.example&type=quic", quic},
		"xhttp":                  {vless + "security=tls&sni=a.example&type=xhttp&alpn=h2,h3", tls("a.example")},
		"xhttp over http/3":      {vless + "security=tls&sni=a.example&type=xhttp&alpn=h3", quic},
		"xhttp, h3, reality":     {vless + "security=reality&sni=a.example&pbk=AAAA&type=xhttp&alpn=h3", tls("a.example")},
		"http/3 under a mask":    {vless + "security=tls&type=xhttp&alpn=h3&fm=%7B%22udp%22%3A%5B%7B%22type%22%3A%22salamander%22%7D%5D%7D", none},
		"http/3 after noise":     {vless + "security=tls&type=xhttp&alpn=h3&fm=%7B%22udp%22%3A%5B%7B%22type%22%3A%22noise%22%7D%5D%7D", quic},
		"tls in fragments":       {vless + "security=tls&sni=a.example&type=tcp&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22fragment%22%7D%5D%7D", tls("a.example")},
		"tls under a mask":       {vless + "security=tls&sni=a.example&type=tcp&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22header-custom%22%7D%5D%7D", none},
		"socks":                  {"socks5://192.0.2.1:1080", none},
		"https proxy":            {"https://u:p@192.0.2.1:443", tls("")},
		"shadowsocks":            {"ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:8388", none},
		"shadowtls":              {"ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:443?plugin=shadow-tls%3Bhost%3Da.example%3Bpassword%3Dx%3Bversion%3D3", tls("a.example")},
		"v2ray-plugin over tls":  {"ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Da.example", tls("a.example")},
		"v2ray-plugin, plain":    {"ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:80?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Da.example", none},
		"simple-obfs":            {"ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:443?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Da.example", none},
		"hysteria2":              {"hysteria2://pw@192.0.2.1:443?mport=2000-3000", Handshake{Kind: QUICHandshake, Ports: "2000-3000"}},
		"hysteria2, obfuscated":  {"hysteria2://pw@192.0.2.1:443?obfs=salamander&obfs-password=x", none},
		"hysteria over faketcp":  {"hysteria://192.0.2.1:443?protocol=faketcp&auth=a&upmbps=1&downmbps=1", none},
		"tuic":                   {"tuic://" + id + ":pw@192.0.2.1:443", quic},
		"json vless":             {xray("vless", vnext, `{"network":"raw","security":"reality"}`), tls("")},
		"json xhttp over http/3": {xray("vless", vnext, `{"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h3"]}}`), quic},
		"json xhttp":             {xray("vless", vnext, `{"network":"splithttp","security":"tls","tlsSettings":{"alpn":["h2","h3"]}}`), tls("")},
		"json hysteria": {xray("hysteria", `{"address":"192.0.2.1","port":443,"version":2}`,
			`{"network":"hysteria","security":"tls","finalmask":{"quicParams":{"udpHop":{"ports":"2000-3000"}}}}`), Handshake{Kind: QUICHandshake, Ports: "2000-3000"}},
		"json hysteria, obfuscated": {xray("hysteria", `{"address":"192.0.2.1","port":443,"version":2}`,
			`{"network":"hysteria","security":"tls","finalmask":{"udp":[{"type":"salamander"}]}}`), none},
		"json wireguard": {js(`{"protocol":"wireguard","settings":{"secretKey":"k","peers":[{"publicKey":"p","endpoint":"192.0.2.1:51820"}]}}`),
			Handshake{Kind: WireGuardHandshake}},
		"json hysteria2, sing-box": {js(`{"type":"hysteria2","server":"192.0.2.1","server_port":443,"server_ports":["2000:3000","4000:5000"],"password":"p","tls":{"enabled":true}}`),
			Handshake{Kind: QUICHandshake, Ports: "2000:3000,4000:5000"}},
		"json hysteria2, sing-box, obfuscated": {js(`{"type":"hysteria2","server":"192.0.2.1","server_port":443,"obfs":{"type":"salamander","password":"x"},"tls":{"enabled":true}}`), none},
		"json tuic, sing-box":                  {js(`{"type":"tuic","server":"192.0.2.1","server_port":443,"uuid":"u","tls":{"enabled":true}}`), quic},
		"json trojan, sing-box":                {js(`{"type":"trojan","server":"192.0.2.1","server_port":443,"password":"p","tls":{"enabled":true}}`), tls("")},
		"json ssh, sing-box":                   {js(`{"type":"ssh","server":"192.0.2.1","server_port":22,"user":"u"}`), none},
	} {
		n, err := ParseNode(c.raw)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := n.Handshake(); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
	proxy, _ := ParseNode("socks5://192.0.2.1:1080")
	proxy.Proxy.TLS, proxy.Proxy.SNI = true, "a.example"
	if got := proxy.Handshake(); got != tls("a.example") {
		t.Errorf("socks over tls: %+v", got)
	}
}
