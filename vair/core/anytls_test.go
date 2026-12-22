package core

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
)

// The examples of anytls-go's docs/uri_scheme.md, read as it defines them.
func TestAnyTLSLinks(t *testing.T) {
	cases := []struct {
		raw           string
		pw, host, sni string
		port          int
		insecure      bool
		name          string
	}{
		{"anytls://letmein@example.com/?sni=real.example.com", "letmein", "example.com", "real.example.com", 443, false, "example.com:443"},
		{"anytls://letmein@example.com/?sni=127.0.0.1&insecure=1", "letmein", "example.com", "127.0.0.1", 443, true, "example.com:443"},
		{"anytls://0fdf77d7-d4ba-455e-9ed9-a98dd6d5489a@[2409:8a71:6a00:1953::615]:8964/?insecure=1", "0fdf77d7-d4ba-455e-9ed9-a98dd6d5489a", "2409:8a71:6a00:1953::615", "", 8964, true, "2409:8a71:6a00:1953::615:8964"},
		{"anytls://p%40ss@example.com:8443/?sni=a.example.com#my%20tag%20with%20spaces", "p@ss", "example.com", "a.example.com", 8443, false, "my tag with spaces"},
	}
	for _, c := range cases {
		n := mustNode(t, c.raw)
		p := n.AnyTLS
		if n.Kind != KindAnyTLS || p == nil {
			t.Fatalf("%s: kind %s", c.raw, n.Kind)
		}
		if p.Password != c.pw || p.Host != c.host || p.SNI != c.sni || p.Port != c.port || p.Insecure != c.insecure {
			t.Errorf("%s: %+v", c.raw, p)
		}
		if n.Name != c.name {
			t.Errorf("%s: name %q, want %q", c.raw, n.Name, c.name)
		}
		if engineForNode(n) != "singbox" || xrayOutboundForNode(n) != nil || nodeUnsupportedReason(n) != "" {
			t.Errorf("%s: engine %s, reason %q — want sing-box", c.raw, engineForNode(n), nodeUnsupportedReason(n))
		}
	}
	if _, err := parseNode("anytls://@example.com/"); err == nil {
		t.Error("a link without a password parsed")
	}
}

func TestAnyTLSOutbound(t *testing.T) {
	out := singboxOutboundForNode(mustNode(t, "anytls://pw@1.2.3.4:443/?sni=a.example.com&insecure=1&fp=unsafe&alpn=h2,http/1.1#x"))
	want := `{"password":"pw","server":"1.2.3.4","server_port":443,"tag":"proxy","tls":{"alpn":["h2","http/1.1"],"enabled":true,"insecure":true,"server_name":"a.example.com","utls":{"enabled":true,"fingerprint":"chrome"}},"type":"anytls"}`
	if got := e26ToJSON(out); got != want {
		t.Errorf("outbound:\n  got  %s\n  want %s", got, want)
	}
	// A domain address with no sni= keeps its name once the address is
	// resolved — here a static host stands in for the lookup.
	n := mustNode(t, "anytls://pw@srv.example.com:443/")
	staticHostsForTest(t, map[string]string{"srv.example.com": "203.0.113.9"})
	if err := preResolveHost(n); err != nil {
		t.Fatal(err)
	}
	if n.AnyTLS.Host != "203.0.113.9" || n.AnyTLS.SNI != "srv.example.com" {
		t.Errorf("pre-resolve: %+v", n.AnyTLS)
	}
	if tgt, ok := vpnTargetOf(n); !ok || tgt.IP != "203.0.113.9" || tgt.SNI != "srv.example.com" || tgt.Port != 443 {
		t.Errorf("VPN-server bypass target: %+v %v", tgt, ok)
	}
	if l := certCheckLabel(mustNode(t, "anytls://pw@1.2.3.4/?insecure=1")); l != "not checked (allowInsecure)" {
		t.Errorf("certificate label %q", l)
	}
}

func TestAnyTLSDedupAndForm(t *testing.T) {
	a := "anytls://pw@Example.com:443/?sni=a.example.com&insecure=1#one"
	if dedupKey(a) != dedupKey("anytls://pw@example.com/?insecure=1&sni=A.example.com#two") {
		t.Error("the same server written two ways is two configs")
	}
	if dedupKey(a) == dedupKey("anytls://PW@example.com:443/?sni=a.example.com&insecure=1") {
		t.Error("the password is case-sensitive")
	}
	in := ConfigForm{Protocol: "anytls", Name: "at", Address: "example.com", Port: 8443, Password: "pw",
		SNI: "a.example.com", ALPN: "h2", Fingerprint: "firefox", AllowInsecure: true}
	u, err := formToURL(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := configToForm(mustNode(t, u)); !reflect.DeepEqual(in, got) {
		t.Errorf("form round trip\n  url:  %s\n  want: %+v\n  got:  %+v", u, in, got)
	}
	links, ok := clashConfigsInText("proxies:\n  - {name: at, type: anytls, server: 1.2.3.4, port: 443, password: pw, sni: a.example.com, skip-cert-verify: true, client-fingerprint: chrome, alpn: [h2], idle-session-timeout: 30}\n")
	if !ok || len(links) != 1 {
		t.Fatalf("clash: %v %v", links, ok)
	}
	if p := mustNode(t, links[0]).AnyTLS; p.Password != "pw" || p.SNI != "a.example.com" || !p.Insecure || p.Fingerprint != "chrome" || p.ALPN != "h2" {
		t.Errorf("clash anytls: %+v", p)
	}
}

// Through a real sing-box: its config check, then a ping through a local
// AnyTLS server (sing-box has the server side too).
func TestAnyTLSThroughSingbox(t *testing.T) {
	xray, singbox := e26Engines(t)
	if singbox == "" {
		t.Skip("sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_SINGBOX unset")
	}
	n := mustNode(t, "anytls://pw@1.2.3.4:443/?sni=a.example.com&fp=randomized&alpn=h2#x")
	// The probe's config, and the ones a connection runs: proxy mode and TUN.
	for label, cfg := range map[string]map[string]interface{}{
		"test":  buildSingboxTestConfig(n, 18888),
		"proxy": buildSingboxProxyConfig(n, 18888, 18889),
		"tun":   buildSingboxTUNConfig(n, "vair-test"),
	} {
		if cfg == nil {
			t.Fatalf("no %s config", label)
		}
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
	e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, map[string]interface{}{
		"log": map[string]interface{}{"level": "warn"},
		"inbounds": []interface{}{map[string]interface{}{
			"type": "anytls", "listen": "127.0.0.1", "listen_port": port,
			"users": []interface{}{map[string]interface{}{"name": "u", "password": "s3cret"}},
			"tls":   map[string]interface{}{"enabled": true, "server_name": "test.local", "certificate_path": certFile, "key_path": keyFile},
		}},
		"outbounds": []interface{}{map[string]interface{}{"type": "direct"}},
	}, port)

	for _, c := range []struct {
		name, raw string
		works     bool
	}{
		{"right password", "anytls://s3cret@127.0.0.1:" + strconv.Itoa(port) + "/?sni=test.local&insecure=1", true},
		{"wrong password", "anytls://nope@127.0.0.1:" + strconv.Itoa(port) + "/?sni=test.local&insecure=1", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := hits.Load()
			delay := int64(-1)
			err := withEngine(mustNode(t, c.raw), pingTestBudget(), func(_ int, tr *http.Transport) error {
				d, e := measurePing(tr, nil)
				delay = d
				return e
			})
			reached := hits.Load() > before
			if c.works && (err != nil || delay < 0 || !reached) {
				t.Fatalf("ping failed: %v (delay %d, reached %v)", err, delay, reached)
			}
			if !c.works && (err == nil || reached) {
				t.Fatalf("a wrong password got through: err %v, reached %v", err, reached)
			}
		})
	}
}

// staticHostsForTest stands a user's static hosts in for DNS for one test.
func staticHostsForTest(t *testing.T, hosts map[string]string) {
	settingsMu.Lock()
	prev := appSettings.StaticHosts
	appSettings.StaticHosts = hosts
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.StaticHosts = prev
		settingsMu.Unlock()
	})
}
