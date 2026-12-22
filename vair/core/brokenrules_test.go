package core

import (
	"path/filepath"
	"testing"

	"vair/internal/link"
)

// Rules an engine would not start on do not reach it: the real engines take the
// configuration, from the lists and from the JSON rules.
func TestBrokenRulesDoNotStopTheEngines(t *testing.T) {
	xray, singbox := e26Engines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray / sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_XRAY / VAIR_TEST_SINGBOX unset")
	}
	dir := filepath.Dir(xray)
	if geo, _ := filepath.Glob(filepath.Join(dir, "geo*.dat")); len(geo) < 2 {
		t.Skip("xray's databases are not beside it")
	}
	SetBinDir(dir)
	t.Cleanup(func() { SetBinDir("") })
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	bad := []string{"geosite:nosuchcategory", "geoip:zz9", "regexp:([", "1.2.3.999/8", "example.com", "geosite:google"}
	for name, edit := range map[string]func(*AppSettings){
		"lists": func(s *AppSettings) { s.DirectDomains, s.ProxyDomains, s.BlockDomains = bad, bad, bad },
		"JSON": func(s *AppSettings) {
			s.RulesJSONEnabled = true
			s.RulesJSON = `[{"domain":["geosite:nosuchcategory","regexp:([","example.com"],"outboundTag":"direct"},{"ip":["geoip:zz9","1.2.3.999","ext:nofile.dat:x"],"outboundTag":"proxy"},{"ip":["GEOIP:ru"],"outboundTag":"block"}]`
		},
	} {
		t.Run(name, func(t *testing.T) {
			withProxySettings(t, func(s *AppSettings) { s.RoutingMode = "proxy_all"; edit(s) })
			node := []*link.Node{configNode("xray")}
			if why := e26Check(t, "xray", xray, proxySession("xray").Xray(node, 1080, 1081)); why != "" {
				t.Errorf("xray: %s", why)
			}
			if why := e26Check(t, "singbox", singbox, hybridTUNConfig(tunSession(), node, "tun-test", 1081)); why != "" {
				t.Errorf("sing-box: %s", why)
			}
		})
	}
}
