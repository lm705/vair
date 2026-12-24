package core

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"

	"vair/internal/link"

	"vair/internal/enginecfg"
)

func shadowTLSLink(port int, opts string) string {
	user := base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA=="))
	return "ss://" + user + "@127.0.0.1:" + strconv.Itoa(port) + "/?plugin=" + url.QueryEscape(opts) + "#stls"
}

func TestShadowTLSConfig(t *testing.T) {
	n := mustNode(t, shadowTLSLink(443, "shadow-tls;host=cloud.example.com;password=stpw;version=3;fp=firefox"))
	if enginecfg.EngineForNode(n) != "singbox" || enginecfg.UnsupportedReason(n) != "" {
		t.Fatalf("engine %s, reason %q", enginecfg.EngineForNode(n), enginecfg.UnsupportedReason(n))
	}
	out := singboxOutboundForNode(n)
	if out["detour"] != "proxy-shadowtls" || out["plugin"] != nil {
		t.Errorf("shadowsocks outbound: %s", e26ToJSON(out))
	}
	cfg := buildSingboxTestConfig(n, 1080)
	comp := cfg["outbounds"].([]interface{})[2:]
	want := `[{"password":"stpw","server":"127.0.0.1","server_port":443,"tag":"proxy-shadowtls","tls":{"enabled":true,"server_name":"cloud.example.com","utls":{"enabled":true,"fingerprint":"firefox"}},"type":"shadowtls","version":3}]`
	if got := e26ToJSON(comp); got != want {
		t.Errorf("companion:\n  got  %s\n  want %s", got, want)
	}
	if outs := cfg["outbounds"].([]interface{}); len(outs) != 3 {
		t.Errorf("the config has %d outbounds, want proxy + direct + shadowtls", len(outs))
	}
	// Version left out: 2, as mihomo's example; no password: nothing to run.
	if o, ok := link.ParseShadowTLSOpts("host=a.com;password=p"); !ok || o.Version != 2 {
		t.Errorf("default version: %+v", o)
	}
	if singboxOutboundForNode(mustNode(t, shadowTLSLink(443, "shadow-tls;host=a.com"))) != nil {
		t.Error("shadow-tls without a password reached sing-box")
	}
	// Its detour is taken: it cannot be a hop of a chain.
	vless := mustNode(t, "vless://"+e26UUID+"@1.2.3.4:443?type=ws&security=tls&sni=a.com&allowInsecure=1")
	if e, why := enginecfg.ChainEngine([]*link.Node{n, vless}); e != "" {
		t.Errorf("chain with a ShadowTLS hop: engine %q (%s)", e, why)
	}
	if segs, why := enginecfg.SplitChain([]*link.Node{n, vless}); why == "" {
		t.Errorf("a ShadowTLS hop was given an engine: %v", segs)
	}
	// From a Clash entry.
	links, ok := link.ClashConfigsInText("proxies:\n  - name: st\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: pw\n" +
		"    plugin: shadow-tls\n    client-fingerprint: chrome\n    plugin-opts: {host: cloud.example.com, password: stpw, version: 3}\n")
	if !ok || len(links) != 1 {
		t.Fatalf("clash: %v %v", links, ok)
	}
	if p := mustNode(t, links[0]).SS; p.PluginName != "shadow-tls" || p.PluginOpts != "host=cloud.example.com;password=stpw;version=3;fp=chrome" {
		t.Errorf("clash shadow-tls: %+v", p)
	}
}

// A ping through a local ShadowTLS v3 server: sing-box's shadowtls inbound,
// its handshake with a local TLS site, and the Shadowsocks inbound behind it.
func TestShadowTLSThroughSingbox(t *testing.T) {
	_, singbox := e26Engines(t)
	if singbox == "" {
		t.Skip("sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_SINGBOX unset")
	}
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

	// The site whose handshake the connection borrows (TLS 1.3, as v3 needs).
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer site.Close()
	siteHost, sitePortS, _ := net.SplitHostPort(site.Listener.Addr().String())
	sitePort, _ := strconv.Atoi(sitePortS)

	pST, pSS := e26FreePort(t), e26FreePort(t)
	e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, map[string]interface{}{
		"log": map[string]interface{}{"level": "warn"},
		"inbounds": []interface{}{
			map[string]interface{}{"type": "shadowtls", "listen": "127.0.0.1", "listen_port": pST, "version": 3,
				"users":     []interface{}{map[string]interface{}{"name": "u", "password": "stpw"}},
				"handshake": map[string]interface{}{"server": siteHost, "server_port": sitePort},
				"detour":    "ss-in"},
			map[string]interface{}{"type": "shadowsocks", "tag": "ss-in", "listen": "127.0.0.1", "listen_port": pSS,
				"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA=="},
		},
		"outbounds": []interface{}{map[string]interface{}{"type": "direct"}},
	}, pST)

	for _, c := range []struct {
		name, opts string
		works      bool
	}{
		{"right password", "shadow-tls;host=example.com;password=stpw;version=3", true},
		{"wrong password", "shadow-tls;host=example.com;password=nope;version=3", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := mustNode(t, shadowTLSLink(pST, c.opts))
			httpPort := e26FreePort(t)
			cfg := buildSingboxTestConfig(n, httpPort)
			if msg := e26Check(t, "singbox", singbox, cfg); msg != "" {
				t.Fatalf("sing-box rejects the config: %s", msg)
			}
			// The test site's certificate is its own; a real camouflage site's
			// is not, and is checked.
			for _, o := range cfg["outbounds"].([]interface{}) {
				if m := o.(map[string]interface{}); m["type"] == "shadowtls" {
					m["tls"].(map[string]interface{})["insecure"] = true
				}
			}
			e26Server(t, singbox, []string{"run", "--disable-color", "-c"}, cfg, httpPort)
			tr := makeSharedTransport(httpPort, "", "")
			defer tr.CloseIdleConnections()
			before := hits.Load()
			d, err := measurePing(context.Background(), tr)
			reached := hits.Load() > before
			if c.works && (err != nil || d < 0 || !reached) {
				t.Fatalf("ping failed: %v (delay %d, reached %v)", err, d, reached)
			}
			if !c.works && reached {
				t.Fatal("a wrong ShadowTLS password got through")
			}
		})
	}
}
