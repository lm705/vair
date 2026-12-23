package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
)

func withMux(t *testing.T, on bool, conc int) {
	t.Helper()
	settingsMu.Lock()
	prevOn, prevN := appSettings.MuxEnabled, appSettings.MuxConcurrency
	appSettings.MuxEnabled, appSettings.MuxConcurrency = on, conc
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.MuxEnabled, appSettings.MuxConcurrency = prevOn, prevN
		settingsMu.Unlock()
	})
}

func TestMuxIsWrittenOnlyWhereTheServerTakesIt(t *testing.T) {
	u := e26UUID
	cases := []struct {
		raw string
		mux bool
	}{
		{"vless://" + u + "@1.2.3.4:443?type=ws&security=tls&sni=a.com", true},
		{"vless://" + u + "@1.2.3.4:443?type=tcp&security=reality&pbk=k&sni=a.com", true},
		{e26VmessLink(map[string]interface{}{"add": "1.2.3.4", "port": 443, "id": u, "net": "ws", "tls": "tls"}), true},
		{"vless://" + u + "@1.2.3.4:443?type=tcp&security=reality&pbk=k&sni=a.com&flow=xtls-rprx-vision", false},
		{"vless://" + u + "@1.2.3.4:443?type=xhttp&security=tls&sni=a.com", false},
		{"trojan://pw@1.2.3.4:443?type=ws&sni=a.com", false},
		{"ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388", false},
	}
	withMux(t, true, 0)
	for _, c := range cases {
		ob := xrayOutboundForNode(mustNode(t, c.raw))
		got := e26ToJSON(ob["settings"].(map[string]interface{})["multiplex"])
		if c.mux && got != `{"maxInnerConns":8}` {
			t.Errorf("%s: mux %s, want it on with 8", c.raw, got)
		}
		if !c.mux && got != "null" {
			t.Errorf("%s: mux %s, want none", c.raw, got)
		}
	}
	// Off: nowhere. And the number is kept within xray's range.
	withMux(t, false, 0)
	if ob := xrayOutboundForNode(mustNode(t, cases[0].raw)); ob["settings"].(map[string]interface{})["multiplex"] != nil {
		t.Error("mux written with the setting off")
	}
	for in, want := range map[int]int{0: 8, -3: 8, 16: 16, 5000: 1024} {
		withMux(t, true, in)
		if n := dialOptions().Mux; n != want {
			t.Errorf("concurrency %d read as %d, want %d", in, n, want)
		}
	}
}

// A ping through a local xray server with Mux on: Mux.Cool is unpacked by the
// server's VLESS inbound as it is, and the config xray is given passes its check.
func TestMuxThroughXray(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" {
		t.Skip("xray not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY unset")
	}
	e26UseEngines(t, xray, singbox)
	withMux(t, true, 4)
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(204)
	}))
	defer target.Close()
	settingsMu.Lock()
	saved := appSettings.PingTestURL
	appSettings.PingTestURL = target.URL + "/generate_204"
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings.PingTestURL = saved; settingsMu.Unlock() })

	port := e26FreePort(t)
	e26Server(t, xray, []string{"run", "-c"}, map[string]interface{}{
		"log": map[string]interface{}{"loglevel": "warning"},
		"inbounds": []interface{}{map[string]interface{}{
			"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings":       map[string]interface{}{"clients": []interface{}{map[string]interface{}{"id": e26UUID}}, "decryption": "none"},
			"streamSettings": map[string]interface{}{"network": "ws", "wsSettings": map[string]interface{}{"path": "/ws"}},
		}},
		"outbounds": []interface{}{map[string]interface{}{"protocol": "freedom",
			"settings": map[string]interface{}{"finalRules": []interface{}{
				map[string]interface{}{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}},
	}, port)
	n := mustNode(t, "vless://"+e26UUID+"@127.0.0.1:"+strconv.Itoa(port)+"?type=ws&path=%2Fws")
	if msg := e26Check(t, "xray", xray, buildXrayConfigForNode(n, 18888, -1)); msg != "" {
		t.Fatalf("xray rejects the config: %s", msg)
	}
	before := hits.Load()
	delay := int64(-1)
	err := withEngine(context.Background(), n, pingTestBudget(), func(ctx context.Context, tr *http.Transport) error {
		d, e := measurePing(ctx, tr)
		delay = d
		return e
	})
	if err != nil || delay < 0 || hits.Load() == before {
		t.Fatalf("ping with Mux failed: %v (delay %d)", err, delay)
	}
}
