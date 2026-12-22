package core

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"

	"vair/internal/link"
)

// The link of v1.hysteria.network/docs/uri-scheme/, read as it defines it.
func TestHysteriaV1Links(t *testing.T) {
	n := mustNode(t, "hysteria://1.2.3.4:36712?protocol=udp&auth=123456&peer=sni.example.com&insecure=1&upmbps=100&downmbps=200&alpn=hysteria&obfs=xplus&obfsParam=ob#Hy%201")
	p := n.Hysteria
	if n.Kind != link.KindHysteria || p == nil {
		t.Fatalf("kind %s", n.Kind)
	}
	if p.Auth != "123456" || p.SNI != "sni.example.com" || !p.Insecure || p.UpMbps != 100 || p.DownMbps != 200 ||
		p.ALPN != "hysteria" || p.Obfs != "ob" || p.Protocol != "udp" || p.Port != 36712 || n.Name != "Hy 1" {
		t.Errorf("parsed: %+v name %q", p, n.Name)
	}
	if engineForNode(n) != "singbox" || nodeUnsupportedReason(n) != "" {
		t.Errorf("engine %s, reason %q", engineForNode(n), nodeUnsupportedReason(n))
	}
	// What others write: the auth in the userinfo, sni=, a port-hopping range,
	// and no speeds at all (the defaults stand in).
	n = mustNode(t, "hysteria://secret@h.example.com:443?sni=a.example.com&mport=20000-30000,443")
	if p := n.Hysteria; p.Auth != "secret" || p.SNI != "a.example.com" || p.UpMbps != link.HysteriaDefaultUp || p.DownMbps != link.HysteriaDefaultDown || p.Ports != "20000-30000,443" {
		t.Errorf("variants: %+v", p)
	}
	// sing-box has udp only.
	n = mustNode(t, "hysteria://1.2.3.4:443?protocol=faketcp&upmbps=10&downmbps=50")
	if r := nodeUnsupportedReason(n); r != link.HysteriaProtocolUnsupported || singboxOutboundForNode(n) != nil {
		t.Errorf("faketcp: reason %q", r)
	}
	// hysteria2:// is not hysteria://.
	if n := mustNode(t, "hysteria2://pw@1.2.3.4:443"); n.Kind != link.KindHysteria2 {
		t.Errorf("hysteria2 link read as %s", n.Kind)
	}
}

func TestHysteriaV1Outbound(t *testing.T) {
	out := singboxOutboundForNode(mustNode(t, "hysteria://1.2.3.4:443?auth=a&peer=s.example.com&upmbps=30&downmbps=200&obfs=xplus&obfsParam=ob&mport=20000-30000,443"))
	want := `{"auth_str":"a","down_mbps":200,"obfs":"ob","server":"1.2.3.4","server_port":443,"server_ports":["20000:30000","443:443"],"tag":"proxy","tls":{"alpn":["hysteria"],"enabled":true,"server_name":"s.example.com"},"type":"hysteria","up_mbps":30}`
	if got := e26ToJSON(out); got != want {
		t.Errorf("outbound:\n  got  %s\n  want %s", got, want)
	}
	// Hysteria2's port hopping reaches the engine too now.
	out = singboxOutboundForNode(mustNode(t, "hysteria2://pw@1.2.3.4:443?sni=a.example.com&mport=443-450"))
	if e26ToJSON(out["server_ports"]) != `["443:450"]` {
		t.Errorf("hysteria2 server_ports: %s", e26ToJSON(out))
	}
	// So does its speed, in the boxes of the form and in the engine.
	n := mustNode(t, "hysteria2://pw@1.2.3.4:443?sni=a.example.com&upmbps=20&down=100+Mbps")
	if out = singboxOutboundForNode(n); out["up_mbps"] != 20 || out["down_mbps"] != 100 {
		t.Errorf("hysteria2 speed: %s", e26ToJSON(out))
	}
	f := link.ConfigToForm(n)
	if f.UpMbps != "20" || f.DownMbps != "100" {
		t.Errorf("hysteria2 speed in the form: %q %q", f.UpMbps, f.DownMbps)
	}
	if out = singboxOutboundForNode(mustNode(t, "hysteria2://pw@1.2.3.4:443")); out["up_mbps"] != nil || out["down_mbps"] != nil {
		t.Errorf("hysteria2 without a speed: %s", e26ToJSON(out))
	}
	if link.DedupKey("hysteria2://pw@1.2.3.4:443?up=20") == link.DedupKey("hysteria2://pw@1.2.3.4:443") {
		t.Error("another speed is another config")
	}
	for in, want := range map[string]string{
		"20000-30000,443": `["20000:30000","443:443"]`, "443:450": `["443:450"]`, "x,10-5,70000": "null", "": "null",
	} {
		if got := e26ToJSON(singboxServerPorts(in)); got != want {
			t.Errorf("singboxServerPorts(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestHysteriaV1DedupFormClash(t *testing.T) {
	a := "hysteria://1.2.3.4:443?auth=a&peer=s.example.com&upmbps=30&downmbps=200#one"
	if link.DedupKey(a) != link.DedupKey("hysteria://1.2.3.4:443?downmbps=200&upmbps=30&peer=S.example.com&auth=a#two") {
		t.Error("the same server written two ways is two configs")
	}
	if link.DedupKey(a) == link.DedupKey("hysteria://1.2.3.4:443?auth=b&peer=s.example.com&upmbps=30&downmbps=200") {
		t.Error("another auth is another config")
	}
	in := link.ConfigForm{Protocol: "hysteria", Name: "hy1", Address: "h.example.com", Port: 443, Password: "auth",
		SNI: "s.example.com", ALPN: "h3", AllowInsecure: true, UpMbps: "30", DownMbps: "200", ObfsPassword: "ob", PortHopping: "443-450"}
	u, err := link.FormToURL(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := link.ConfigToForm(mustNode(t, u)); !reflect.DeepEqual(in, got) {
		t.Errorf("form round trip\n  url:  %s\n  want: %+v\n  got:  %+v", u, in, got)
	}
	links, ok := link.ClashConfigsInText("proxies:\n" +
		"  - {name: h1, type: hysteria, server: 1.2.3.4, port: 443, auth-str: pw, up: \"30 Mbps\", down: 200, obfs: ob, sni: a.example.com, skip-cert-verify: true, ports: 1000-2000, protocol: udp}\n" +
		"  - {name: h1tcp, type: hysteria, server: 1.2.3.4, port: 443, auth-str: pw, up: 30, down: 200, protocol: faketcp}\n")
	if !ok || len(links) != 2 {
		t.Fatalf("clash: %v %v", links, ok)
	}
	if p := mustNode(t, links[0]).Hysteria; p.Auth != "pw" || p.UpMbps != 30 || p.DownMbps != 200 || p.Obfs != "ob" || !p.Insecure || p.Ports != "1000-2000" {
		t.Errorf("clash hysteria: %+v", p)
	}
	if r := nodeUnsupportedReason(mustNode(t, links[1])); r != link.HysteriaProtocolUnsupported {
		t.Errorf("clash faketcp: reason %q", r)
	}
}

// Through a real sing-box: its checks, then a ping through a local Hysteria
// v1 server.
func TestHysteriaV1ThroughSingbox(t *testing.T) {
	xray, singbox := e26Engines(t)
	if singbox == "" {
		t.Skip("sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_SINGBOX unset")
	}
	n := mustNode(t, "hysteria://1.2.3.4:443?auth=a&peer=s.example.com&upmbps=30&downmbps=200&obfsParam=ob&mport=20000-30000")
	for label, cfg := range map[string]map[string]interface{}{
		"test":  buildSingboxTestConfig(n, 18888),
		"proxy": buildSingboxProxyConfig(n, 18888, 18889),
		"tun":   buildSingboxTUNConfig(n, "vair-test"),
	} {
		if msg := e26Check(t, "singbox", singbox, cfg); msg != "" {
			t.Fatalf("sing-box rejects the %s config: %s", label, msg)
		}
	}
	e26UseEngines(t, xray, singbox)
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

	certFile, keyFile, _ := e26SelfSigned(t, t.TempDir(), "test.local")
	port := e26FreePort(t)
	// UDP: e26Server waits for no TCP port here; the first ping waits out the start.
	e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, map[string]interface{}{
		"log": map[string]interface{}{"level": "warn"},
		"inbounds": []interface{}{map[string]interface{}{
			"type": "hysteria", "listen": "127.0.0.1", "listen_port": port,
			"up_mbps": 100, "down_mbps": 100, "obfs": "ob",
			"users": []interface{}{map[string]interface{}{"name": "u", "auth_str": "s3cret"}},
			"tls":   map[string]interface{}{"enabled": true, "alpn": []string{"hysteria"}, "certificate_path": certFile, "key_path": keyFile},
		}},
		"outbounds": []interface{}{map[string]interface{}{"type": "direct"}},
	})
	link := "hysteria://127.0.0.1:" + strconv.Itoa(port) + "?auth=s3cret&peer=test.local&insecure=1&upmbps=50&downmbps=50&obfs=xplus&obfsParam=ob"
	before := hits.Load()
	delay := int64(-1)
	err := withEngine(mustNode(t, link), pingTestBudget(), func(_ int, tr *http.Transport) error {
		d, e := measurePing(tr, nil)
		delay = d
		return e
	})
	if err != nil || delay < 0 || hits.Load() == before {
		t.Fatalf("ping failed: %v (delay %d, reached %v)", err, delay, hits.Load() > before)
	}
}
