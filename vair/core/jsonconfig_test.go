package core

import (
	"os"
	"strings"
	"testing"

	"vair/internal/link"

	"vair/internal/enginecfg"
)

const xrayVlessReality = `{
  "tag": "proxy-de",
  "protocol": "vless",
  "settings": {"vnext": [{"address": "de.example.net", "port": 443,
    "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
  "streamSettings": {"network": "raw", "security": "reality",
    "realitySettings": {"serverName": "www.microsoft.com", "publicKey": "abc", "shortId": "01", "fingerprint": "chrome"}}
}`

const singboxTrojanWS = `{
  "type": "trojan", "tag": "nl", "server": "nl.example.net", "server_port": 8443,
  "password": "secret",
  "tls": {"enabled": true},
  "transport": {"type": "ws", "path": "/tr"}
}`

// linkFor is the one link a text is expected to become.
func linkFor(t *testing.T, text string) string {
	t.Helper()
	links, ok := link.JSONConfigsInText(text)
	if !ok || len(links) != 1 {
		t.Fatalf("want one link, got ok=%v %d", ok, len(links))
	}
	return links[0]
}

func TestAJSONOutboundBecomesANodeOfItsOwnEngine(t *testing.T) {
	n, err := link.ParseNode(linkFor(t, xrayVlessReality))
	if err != nil {
		t.Fatal(err)
	}
	if n.Kind != link.KindJSON || n.JSON.Engine != "xray" || enginecfg.EngineForNode(n) != "xray" {
		t.Fatalf("kind %s, engine %s", n.Kind, enginecfg.EngineForNode(n))
	}
	if n.Host != "de.example.net" || n.Port != 443 || n.Network != "tcp" || n.Security != "reality" {
		t.Errorf("recognised as %s:%d %s/%s", n.Host, n.Port, n.Network, n.Security)
	}
	if n.Name != "proxy-de" {
		t.Errorf("name %q, want the outbound's tag", n.Name)
	}
	if ob := xrayOutboundForNode(n); ob == nil || ob["tag"] != "proxy" {
		t.Errorf("xray outbound %v", ob)
	}
	if singboxOutboundForNode(n) != nil {
		t.Error("an xray outbound was offered to sing-box")
	}

	s, err := link.ParseNode(linkFor(t, singboxTrojanWS))
	if err != nil {
		t.Fatal(err)
	}
	if enginecfg.EngineForNode(s) != "singbox" || s.Host != "nl.example.net" || s.Port != 8443 || s.Network != "ws" || s.Security != "tls" {
		t.Errorf("sing-box outbound recognised as %s %s:%d %s/%s", enginecfg.EngineForNode(s), s.Host, s.Port, s.Network, s.Security)
	}
	if xrayOutboundForNode(s) != nil || singboxOutboundForNode(s) == nil {
		t.Error("a sing-box outbound went to the wrong engine")
	}
	if cfg := buildSingboxTestConfig(s, 20000); cfg == nil {
		t.Error("no sing-box test config for a sing-box JSON node")
	}
	if cfg := buildXrayConfigForNode(n, 20001, -1); cfg == nil {
		t.Error("no xray config for an xray JSON node")
	}
}

// The builders write into what they are given — the tag, the fragment dialer,
// a chain's detour. The node's own outbound must come through untouched.
func TestTheEngineGetsACopy(t *testing.T) {
	n, _ := link.ParseNode(linkFor(t, xrayVlessReality))
	ob := xrayOutboundForNode(n)
	ob["streamSettings"].(map[string]interface{})["sockopt"] = map[string]interface{}{"dialerProxy": "fragment"}
	if _, ok := n.JSON.Outbound["streamSettings"].(map[string]interface{})["sockopt"]; ok {
		t.Fatal("writing into the engine's outbound changed the node")
	}
	if _, ok := n.JSON.Outbound["tag"]; ok {
		t.Error("the stored outbound kept its tag")
	}
}

// A whole configuration contributes its servers and skips its helpers; an
// array of them — a JSON subscription — contributes all of theirs.
func TestWholeConfigurationsAndArrays(t *testing.T) {
	whole := `{"remarks": "Germany", "inbounds": [], "outbounds": [` + xrayVlessReality +
		`, {"tag":"direct","protocol":"freedom"}, {"tag":"block","protocol":"blackhole"}]}`
	links, ok := link.JSONConfigsInText(whole)
	if !ok || len(links) != 1 {
		t.Fatalf("whole config: ok=%v, %d links", ok, len(links))
	}
	if n, err := link.ParseNode(links[0]); err != nil || n.Name != "Germany" {
		t.Errorf("named %q (%v), want the configuration's remarks", n.Name, err)
	}
	arr := "[" + whole + `, {"outbounds": [` + singboxTrojanWS + `, {"type":"direct","tag":"direct"}]}]`
	links, _ = link.JSONConfigsInText(arr)
	if len(links) != 2 {
		t.Fatalf("array: %d links, want 2", len(links))
	}
	entries := parseConfigLines(arr)
	if len(entries) != 2 || entries[0].Protocol != "json" || entries[1].Protocol != "json" {
		t.Errorf("pasted as %d rows", len(entries))
	}
	if _, ok := link.JSONConfigsInText("vless://a@b:1#x"); ok {
		t.Error("a link was taken for JSON")
	}
}

// Under a standing block the engine's own lookups do not get out, so the name
// is resolved here and written into the outbound; with TLS the name goes where
// the certificate is checked, and a REALITY camouflage name is left alone.
func TestTheServerIsResolvedIntoTheOutbound(t *testing.T) {
	settingsMu.Lock()
	prev := appSettings.StaticHosts
	appSettings.StaticHosts = map[string]string{"de.example.net": "203.0.113.7", "nl.example.net": "203.0.113.8"}
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings.StaticHosts = prev
		settingsMu.Unlock()
	}()

	n, _ := link.ParseNode(linkFor(t, xrayVlessReality))
	if err := preResolveHost(n); err != nil {
		t.Fatal(err)
	}
	vnext := n.JSON.Outbound["settings"].(map[string]interface{})["vnext"].([]interface{})[0].(map[string]interface{})
	if vnext["address"] != "203.0.113.7" || n.Host != "203.0.113.7" {
		t.Errorf("address %v, host %s", vnext["address"], n.Host)
	}
	rs := n.JSON.Outbound["streamSettings"].(map[string]interface{})["realitySettings"].(map[string]interface{})
	if rs["serverName"] != "www.microsoft.com" {
		t.Errorf("REALITY server name changed to %v", rs["serverName"])
	}

	s, _ := link.ParseNode(linkFor(t, singboxTrojanWS))
	if err := preResolveHost(s); err != nil {
		t.Fatal(err)
	}
	if s.JSON.Outbound["server"] != "203.0.113.8" {
		t.Errorf("sing-box server %v", s.JSON.Outbound["server"])
	}
	if sni := s.JSON.Outbound["tls"].(map[string]interface{})["server_name"]; sni != "nl.example.net" {
		t.Errorf("TLS server name %v, want the original host", sni)
	}
}

// The form takes one server, keeps the name it is given, and gives the JSON
// back for editing.
func TestTheFormTakesOneJSONServer(t *testing.T) {
	u, err := link.FormToURL(link.ConfigForm{Protocol: "json", Name: "My DE", JSON: xrayVlessReality})
	if err != nil {
		t.Fatal(err)
	}
	n, err := link.ParseNode(u)
	if err != nil || n.Name != "My DE" {
		t.Fatalf("name %q, err %v", n.Name, err)
	}
	f := link.ConfigToForm(n)
	if f.Protocol != "json" || !strings.Contains(f.JSON, `"de.example.net"`) {
		t.Errorf("form back: %+v", f)
	}
	u2, err := link.FormToURL(f)
	if err != nil || link.NodeBody(u2) != link.NodeBody(u) {
		t.Errorf("edit without changes changed the config: %v", err)
	}
	two := `{"outbounds": [` + xrayVlessReality + `, ` + singboxTrojanWS + `]}`
	if _, err := link.FormToURL(link.ConfigForm{Protocol: "json", JSON: two}); err == nil || !strings.Contains(err.Error(), "2 servers") {
		t.Errorf("two servers in the form: %v", err)
	}
	if res := BuildConfigURL(link.ConfigForm{Protocol: "json", JSON: singboxTrojanWS}); res.Error != "" || !strings.Contains(res.Summary, "sing-box · trojan · nl.example.net:8443") {
		t.Errorf("summary %q, error %q", res.Summary, res.Error)
	}
}

// A JSON node chains like any other of its engine: an xray outbound with xray
// hops, a sing-box outbound with sing-box ones — and never across the two.
func TestJSONNodesChainWithTheirOwnEngine(t *testing.T) {
	xj, _ := link.ParseNode(linkFor(t, xrayVlessReality))
	sj, _ := link.ParseNode(linkFor(t, singboxTrojanWS))
	vl, err := link.ParseNode("vless://11111111-2222-3333-4444-555555555555@a.example.net:443?security=tls&type=ws#v")
	if err != nil {
		t.Fatal(err)
	}
	hy, err := link.ParseNode("hysteria2://pass@b.example.net:443#h")
	if err != nil {
		t.Fatal(err)
	}
	if e, why := enginecfg.ChainEngine([]*link.Node{xj, vl}); e != "xray" || buildXrayChainConfig([]*link.Node{xj, vl}, 20002, -1) == nil {
		t.Errorf("xray JSON + vless: engine %q (%s)", e, why)
	}
	if e, why := enginecfg.ChainEngine([]*link.Node{hy, sj}); e != "singbox" || buildSingboxChainProxyConfig([]*link.Node{hy, sj}, 20003, -1) == nil {
		t.Errorf("hysteria2 + sing-box JSON: engine %q (%s)", e, why)
	}
	if e, _ := enginecfg.ChainEngine([]*link.Node{xj, sj}); e != "" {
		t.Errorf("an xray outbound and a sing-box outbound were chained on %q", e)
	}
	// And a refused one keeps its name in the table.
	entries := parseConfigLines(`{"tag":"mine","protocol":"freedom"}`)
	if len(entries) != 1 || entries[0].Name != "mine" || entries[0].PingErr == "" {
		t.Errorf("refused row: %+v", entries)
	}
}

// A JSON file as a tab's source is one document, read whole — not lines, of
// which none would look like a link.
func TestAJSONFileSourceIsReadWhole(t *testing.T) {
	path := t.TempDir() + "/sub.json"
	body := "\ufeff[" + `{"remarks":"a","outbounds":[` + xrayVlessReality + `]},` + singboxTrojanWS + "]"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := parseConfigFile(path)
	if err != nil || len(entries) != 2 || entries[0].Protocol != "json" {
		t.Fatalf("%d entries, err %v", len(entries), err)
	}
}
