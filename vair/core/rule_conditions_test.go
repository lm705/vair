package core

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRuleConditionsAreRead(t *testing.T) {
	for in, want := range map[string]string{
		"port:443":            "port:443",
		"PORT: 80, 443":       "port:80,443",
		"port:1000-2000":      "port:1000-2000",
		"port:1000:2000":      "port:1000-2000",
		"udp:443":             "udp:443",
		"TCP:22,8000-9000":    "tcp:22,8000-9000",
		"network:udp":         "network:udp",
		"protocol:BitTorrent": "protocol:bittorrent",
		"protocol:quic":       "protocol:quic",
	} {
		cs := CheckRules([]string{in})
		if len(cs) != 1 || cs[0].Error != "" || cs[0].Value != want {
			t.Errorf("%q: %+v, want %q", in, cs, want)
		}
	}
	for in, code := range map[string]string{
		"port:0": "port", "port:70000": "port", "port:20-10": "port", "port:x": "port", "udp:": "port",
		"protocol:smtp": "protocol", "network:icmp": "protocol",
	} {
		if cs := CheckRules([]string{in}); len(cs) != 1 || cs[0].Error != code {
			t.Errorf("%q: %+v, want error %q", in, cs, code)
		}
	}
	// What only wants site names passes them by.
	if dpiHosts([]string{"port:443", "example.com"})[0] != "example.com" {
		t.Error("DPI hosts took a port condition")
	}
	if ruleEntryTracked("port:443") || !ruleEntryTracked("example.com") {
		t.Error("tracking: a condition is not counted, a site is")
	}
}

func TestRuleConditionsInBothEngines(t *testing.T) {
	b := classifyRules([]string{"port:80,443", "port:1000-2000", "udp:443", "network:udp", "protocol:bittorrent", "protocol:stun", "example.com"})
	xr := e26ToJSON(xrayRules(b, "block"))
	for _, want := range []string{
		`{"outboundTag":"block","port":"80,443,1000-2000","type":"field"}`,
		`{"network":"udp","outboundTag":"block","port":"443","type":"field"}`,
		`{"network":"udp","outboundTag":"block","type":"field"}`,
		`{"outboundTag":"block","protocol":["bittorrent"],"type":"field"}`,
		`"domain":["domain:example.com"]`,
	} {
		if !strings.Contains(xr, want) {
			t.Errorf("xray rules lack %s: %s", want, xr)
		}
	}
	sb := e26ToJSON(singboxRules(b, "", true))
	for _, want := range []string{
		`{"action":"reject","port":[80,443],"port_range":["1000:2000"]}`,
		`{"action":"reject","network":["udp"],"port":[443]}`,
		`{"action":"reject","network":["udp"]}`,
		`{"action":"reject","protocol":["bittorrent","stun"]}`,
		`"domain_suffix":["example.com"]`,
	} {
		if !strings.Contains(sb, want) {
			t.Errorf("sing-box rules lack %s: %s", want, sb)
		}
	}
	// A DNS query has a name, not a port: only the site goes into DNS rules.
	if d := e26ToJSON(dnsListRules([]string{"port:443", "protocol:quic", "example.com"}, "dns-direct")); d != `[{"domain_suffix":["example.com"],"server":"dns-direct"}]` {
		t.Errorf("DNS rules: %s", d)
	}
}

// Real engines, the full configuration a proxy connection runs: a request to
// a local site goes direct (the local network), unless a block rule on its
// port, or on its protocol, stops it first.
func TestRuleConditionsThroughEngines(t *testing.T) {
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

	// The server is never reached: the target is on the local network.
	vless := mustNode(t, "vless://"+e26UUID+"@10.255.255.1:443?type=tcp&security=tls&sni=a.example.com")
	hy2 := mustNode(t, "hy2://pw@10.255.255.1:443?sni=a.example.com")
	for _, c := range []struct {
		name  string
		block []string
		pass  bool
	}{
		{"nothing blocked", nil, true},
		{"the port blocked", []string{"port:" + tport}, false},
		{"tcp and the port blocked", []string{"tcp:" + tport}, false},
		{"another port blocked", []string{"udp:" + tport, "port:1"}, true},
		{"http blocked", []string{"protocol:http"}, false},
	} {
		for _, engine := range []string{"xray", "singbox"} {
			t.Run(engine+"/"+c.name, func(t *testing.T) {
				withRuleOrderLists(t, nil, c.block, nil, nil)
				httpPort, socksPort := e26FreePort(t), e26FreePort(t)
				var cfg map[string]interface{}
				bin := xray
				if engine == "xray" {
					cfg = buildXrayConfigForNode(vless, httpPort, socksPort, "", "", "", "")
				} else {
					cfg, bin = buildSingboxProxyConfig(hy2, httpPort, socksPort), singbox
				}
				if msg := e26Check(t, engine, bin, cfg); msg != "" {
					t.Fatalf("%s rejects the config: %s", engine, msg)
				}
				args := []string{"run", "-c"}
				if engine == "singbox" {
					args = []string{"run", "--disable-color", "-c"}
				}
				e26Server(t, bin, args, cfg, httpPort)
				tr := makeSharedTransport(httpPort, "", "")
				defer tr.CloseIdleConnections()
				before := hits.Load()
				d, err := measurePing(tr, nil)
				reached := hits.Load() > before
				if c.pass && (err != nil || d < 0 || !reached) {
					t.Fatalf("the site should be reached: %v (reached %v)", err, reached)
				}
				if !c.pass && reached {
					t.Fatal("the block rule let the request through")
				}
			})
		}
	}
}
