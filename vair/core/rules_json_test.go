package core

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func withJSONRules(t *testing.T, on bool, text string) {
	t.Helper()
	settingsMu.Lock()
	prevOn, prevText := appSettings.RulesJSONEnabled, appSettings.RulesJSON
	appSettings.RulesJSONEnabled, appSettings.RulesJSON = on, text
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings.RulesJSONEnabled, appSettings.RulesJSON = prevOn, prevText
		settingsMu.Unlock()
	})
}

// With the switch on, the JSON rules stand in for the lists — first, ahead of
// the local network — and the names of a domain-only rule resolve as its
// traffic goes, a through-VPN one ahead.
func TestRulesJSONReplaceTheLists(t *testing.T) {
	withRuleOrderLists(t, nil, []string{"listed-block.example"}, []string{"listed-direct.example"}, []string{"listed-proxy.example"})
	withJSONRules(t, true, `[{"domain": ["domain:json-proxy.example"], "outboundTag": "proxy"},
	  {"domain": ["domain:example"], "outboundTag": "direct"},
	  {"domain": ["domain:json-direct-port.example"], "port": "443", "outboundTag": "direct"}]`)
	xr := xrayRoutingForProxy()["rules"].([]interface{})
	sb := singboxRoutingRules(true)
	for _, rules := range [][]interface{}{xr, sb} {
		j := e26ToJSON(rules)
		if strings.Contains(j, "listed-") {
			t.Errorf("a list was applied with the JSON rules on: %s", j)
		}
		if p, l := ruleContains(rules, "json-proxy.example"), max(ruleContains(rules, "geoip:private"), ruleContains(rules, "ip_is_private")); p < 0 || p > l {
			t.Errorf("the JSON rules do not come first: %s", j)
		}
	}
	settingsMu.Lock()
	prevLeak := appSettings.DNSLeakProtection
	appSettings.DNSLeakProtection = true
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings.DNSLeakProtection = prevLeak; settingsMu.Unlock() })
	dns := buildDNSBlock(true, false)["rules"].([]interface{})
	p, d := rulePos(dns, "json-proxy.example"), rulePos(dns, "example\"]")
	if p < 0 || d < 0 || p > d {
		t.Errorf("DNS: through-VPN at %d, without-VPN at %d: %s", p, d, e26ToJSON(dns))
	}
	if strings.Contains(e26ToJSON(dns), "json-direct-port") || strings.Contains(e26ToJSON(dns), "listed-") {
		t.Errorf("DNS took a rule with a port, or a list: %s", e26ToJSON(dns))
	}
	// Off again: the lists are back.
	withJSONRules(t, false, "")
	if !strings.Contains(e26ToJSON(singboxRoutingRules(true)), "listed-direct.example") {
		t.Error("the lists did not come back with the JSON rules off")
	}
}

// Real engines, the full proxy-mode configuration: an IP + port rule blocks a
// request to a local site on both; another port lets it through; a logical
// rule is accepted by sing-box.
func TestRulesJSONThroughEngines(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(204)
	}))
	defer target.Close()
	_, tport, _ := net.SplitHostPort(target.Listener.Addr().String())
	settingsMu.Lock()
	saved := appSettings
	appSettings.PingTestURL = target.URL + "/generate_204"
	appSettings.RoutingMode = "proxy_all"
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })

	vless := mustNode(t, "vless://"+e26UUID+"@10.255.255.1:443?type=tcp&security=tls&sni=a.example.com")
	hy2 := mustNode(t, "hy2://pw@10.255.255.1:443?sni=a.example.com")
	for _, c := range []struct {
		name, json string
		pass       bool
	}{
		{"ip and port blocked", `[{"ip": ["127.0.0.1/32"], "port": "` + tport + `", "outboundTag": "block"}]`, false},
		{"ip and another port", `[{"ip": ["127.0.0.1/32"], "port": "1", "outboundTag": "block"}]`, true},
		{"logical and, other domain", `[{"domain": ["domain:other.example"], "ip": ["127.0.0.0/8"], "outboundTag": "block"}, {"protocol": ["stun"], "outboundTag": "block"}]`, true},
	} {
		for _, engine := range []string{"xray", "singbox"} {
			t.Run(engine+"/"+c.name, func(t *testing.T) {
				withJSONRules(t, true, c.json)
				httpPort, socksPort := e26FreePort(t), e26FreePort(t)
				var cfg map[string]interface{}
				bin, args := xray, []string{"run", "-c"}
				if engine == "xray" {
					cfg = buildXrayConfigForNode(vless, httpPort, socksPort)
				} else {
					cfg, bin, args = buildSingboxProxyConfig(hy2, httpPort, socksPort), singbox, []string{"run", "--disable-color", "-c"}
				}
				if msg := e26Check(t, engine, bin, cfg); msg != "" {
					t.Fatalf("%s rejects the config: %s", engine, msg)
				}
				e26Server(t, bin, args, cfg, httpPort)
				tr := makeSharedTransport(httpPort, "", "")
				defer tr.CloseIdleConnections()
				before := hits.Load()
				d, err := measurePing(context.Background(), tr)
				reached := hits.Load() > before
				if c.pass && (err != nil || d < 0 || !reached) {
					t.Fatalf("the site should be reached: %v (reached %v)", err, reached)
				}
				if !c.pass && reached {
					t.Fatal("the rule let the request through")
				}
			})
		}
	}
}

// ruleContains is the position of the first rule whose JSON contains s.
func ruleContains(rules []interface{}, s string) int {
	for i, r := range rules {
		if strings.Contains(e26ToJSON(r), s) {
			return i
		}
	}
	return -1
}
