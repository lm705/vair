package core

import (
	"os"
	"strings"
	"testing"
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
	links, ok := jsonConfigsInText(text)
	if !ok || len(links) != 1 {
		t.Fatalf("want one link, got ok=%v %d", ok, len(links))
	}
	return links[0]
}

func TestAJSONOutboundBecomesANodeOfItsOwnEngine(t *testing.T) {
	n, err := parseNode(linkFor(t, xrayVlessReality))
	if err != nil {
		t.Fatal(err)
	}
	if n.Kind != KindJSON || n.JSON.Engine != "xray" || engineForNode(n) != "xray" {
		t.Fatalf("kind %s, engine %s", n.Kind, engineForNode(n))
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

	s, err := parseNode(linkFor(t, singboxTrojanWS))
	if err != nil {
		t.Fatal(err)
	}
	if engineForNode(s) != "singbox" || s.Host != "nl.example.net" || s.Port != 8443 || s.Network != "ws" || s.Security != "tls" {
		t.Errorf("sing-box outbound recognised as %s %s:%d %s/%s", engineForNode(s), s.Host, s.Port, s.Network, s.Security)
	}
	if xrayOutboundForNode(s) != nil || singboxOutboundForNode(s) == nil {
		t.Error("a sing-box outbound went to the wrong engine")
	}
	if cfg := buildSingboxTestConfig(s, 20000); cfg == nil {
		t.Error("no sing-box test config for a sing-box JSON node")
	}
	if cfg := buildXrayConfigForNode(n, 20001, -1, "", "", "", ""); cfg == nil {
		t.Error("no xray config for an xray JSON node")
	}
}

// The builders write into what they are given — the tag, the fragment dialer,
// a chain's detour. The node's own outbound must come through untouched.
func TestTheEngineGetsACopy(t *testing.T) {
	n, _ := parseNode(linkFor(t, xrayVlessReality))
	ob := xrayOutboundForNode(n)
	ob["streamSettings"].(map[string]interface{})["sockopt"] = map[string]interface{}{"dialerProxy": "fragment"}
	if _, ok := n.JSON.Outbound["streamSettings"].(map[string]interface{})["sockopt"]; ok {
		t.Fatal("writing into the engine's outbound changed the node")
	}
	if _, ok := n.JSON.Outbound["tag"]; ok {
		t.Error("the stored outbound kept its tag")
	}
}

// What a JSON object can say and a link cannot, refused with the reason.
func TestOutboundsThatAreNotOneVPNServerAreRefused(t *testing.T) {
	cases := map[string]string{
		`{"protocol":"freedom","settings":{}}`:  "straight out",
		`{"type":"direct"}`:                     "straight out",
		`{"type":"selector","outbounds":["a"]}`: "chooses between",
		`{"type":"tor"}`:                        "not one Vair can run",
		`{"protocol":"vless","settings":{"vnext":[{"address":"a.net","port":1},{"address":"b.net","port":2}]}}`:                       "exactly one",
		`{"protocol":"vless","settings":{"vnext":[{"address":"a.net","port":443}]},"streamSettings":{"sockopt":{"dialerProxy":"x"}}}`: "Chain",
		`{"protocol":"trojan","settings":{"servers":[{"address":"a.net","port":443}]},"proxySettings":{"tag":"x"}}`:                   "Chain",
		`{"type":"vless","server":"a.net","server_port":443,"detour":"x"}`:                                                            "Chain",
		`{"type":"vless","server":"a.net"}`: "port",
		`{"name":"not an outbound"}`:        "neither",
	}
	for text, want := range cases {
		_, err := parseNode(linkFor(t, text))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err %v, want it to say %q", text, err, want)
		}
	}
}

// A whole configuration contributes its servers and skips its helpers; an
// array of them — a JSON subscription — contributes all of theirs.
func TestWholeConfigurationsAndArrays(t *testing.T) {
	whole := `{"remarks": "Germany", "inbounds": [], "outbounds": [` + xrayVlessReality +
		`, {"tag":"direct","protocol":"freedom"}, {"tag":"block","protocol":"blackhole"}]}`
	links, ok := jsonConfigsInText(whole)
	if !ok || len(links) != 1 {
		t.Fatalf("whole config: ok=%v, %d links", ok, len(links))
	}
	if n, err := parseNode(links[0]); err != nil || n.Name != "Germany" {
		t.Errorf("named %q (%v), want the configuration's remarks", n.Name, err)
	}
	arr := "[" + whole + `, {"outbounds": [` + singboxTrojanWS + `, {"type":"direct","tag":"direct"}]}]`
	links, _ = jsonConfigsInText(arr)
	if len(links) != 2 {
		t.Fatalf("array: %d links, want 2", len(links))
	}
	entries := parseConfigLines(arr)
	if len(entries) != 2 || entries[0].Protocol != "json" || entries[1].Protocol != "json" {
		t.Errorf("pasted as %d rows", len(entries))
	}
	if _, ok := jsonConfigsInText("vless://a@b:1#x"); ok {
		t.Error("a link was taken for JSON")
	}
}

// The same outbound, written in another order or tagged differently, is the
// same link — and dedup sees one config.
func TestTheSameOutboundIsTheSameLink(t *testing.T) {
	a := linkFor(t, `{"tag":"one","protocol":"trojan","settings":{"servers":[{"address":"a.net","port":443,"password":"p"}]}}`)
	b := linkFor(t, `{"settings":{"servers":[{"password":"p","port":443,"address":"a.net"}]},"protocol":"trojan","tag":"two"}`)
	if nodeBody(a) != nodeBody(b) {
		t.Errorf("bodies differ:\n%s\n%s", nodeBody(a), nodeBody(b))
	}
	if dedupKey(a) != dedupKey(b) {
		t.Error("dedup keys differ for the same outbound")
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

	n, _ := parseNode(linkFor(t, xrayVlessReality))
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

	s, _ := parseNode(linkFor(t, singboxTrojanWS))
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
	u, err := formToURL(ConfigForm{Protocol: "json", Name: "My DE", JSON: xrayVlessReality})
	if err != nil {
		t.Fatal(err)
	}
	n, err := parseNode(u)
	if err != nil || n.Name != "My DE" {
		t.Fatalf("name %q, err %v", n.Name, err)
	}
	f := configToForm(n)
	if f.Protocol != "json" || !strings.Contains(f.JSON, `"de.example.net"`) {
		t.Errorf("form back: %+v", f)
	}
	u2, err := formToURL(f)
	if err != nil || nodeBody(u2) != nodeBody(u) {
		t.Errorf("edit without changes changed the config: %v", err)
	}
	two := `{"outbounds": [` + xrayVlessReality + `, ` + singboxTrojanWS + `]}`
	if _, err := formToURL(ConfigForm{Protocol: "json", JSON: two}); err == nil || !strings.Contains(err.Error(), "2 servers") {
		t.Errorf("two servers in the form: %v", err)
	}
	if res := BuildConfigURL(ConfigForm{Protocol: "json", JSON: singboxTrojanWS}); res.Error != "" || !strings.Contains(res.Summary, "sing-box · trojan · nl.example.net:8443") {
		t.Errorf("summary %q, error %q", res.Summary, res.Error)
	}
}

// A JSON node chains like any other of its engine: an xray outbound with xray
// hops, a sing-box outbound with sing-box ones — and never across the two.
func TestJSONNodesChainWithTheirOwnEngine(t *testing.T) {
	xj, _ := parseNode(linkFor(t, xrayVlessReality))
	sj, _ := parseNode(linkFor(t, singboxTrojanWS))
	vl, err := parseNode("vless://11111111-2222-3333-4444-555555555555@a.example.net:443?security=tls&type=ws#v")
	if err != nil {
		t.Fatal(err)
	}
	hy, err := parseNode("hysteria2://pass@b.example.net:443#h")
	if err != nil {
		t.Fatal(err)
	}
	if e, why := chainEngine([]*Node{xj, vl}); e != "xray" || buildXrayChainConfig([]*Node{xj, vl}, 20002, -1, "", "", "", "") == nil {
		t.Errorf("xray JSON + vless: engine %q (%s)", e, why)
	}
	if e, why := chainEngine([]*Node{hy, sj}); e != "singbox" || buildSingboxChainProxyConfig([]*Node{hy, sj}, 20003, -1) == nil {
		t.Errorf("hysteria2 + sing-box JSON: engine %q (%s)", e, why)
	}
	if e, _ := chainEngine([]*Node{xj, sj}); e != "" {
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
