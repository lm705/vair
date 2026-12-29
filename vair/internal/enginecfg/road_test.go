package enginecfg

import (
	"encoding/json"
	"strings"
	"testing"

	"vair/internal/link"
)

func TestWhichServersRoam(t *testing.T) {
	const id = "00000000-0000-0000-0000-000000000001"
	for raw, want := range map[string]bool{
		"hysteria2://p@192.0.2.1:443#a":                                    true,
		"tuic://" + id + ":p@192.0.2.1:443#a":                              true,
		"hysteria://192.0.2.1:443?auth=p&upmbps=10&downmbps=10#a":          true,
		"vless://" + id + "@192.0.2.1:443?type=tcp&security=tls&sni=a.b#a": false,
		"trojan://p@192.0.2.1:443#a":                                       false,
	} {
		if got := Roams(mustNode(t, raw)); got != want {
			t.Errorf("%s: %v", raw, got)
		}
	}
}

// The road carries UDP to port 443 whatever the flow, and sends every packet to the
// address it is for; the node itself is left as it was.
func TestARoadCarriesQUIC(t *testing.T) {
	const id = "00000000-0000-0000-0000-000000000001"
	n := mustNode(t, "vless://"+id+"@192.0.2.1:443?type=tcp&security=reality&pbk=f0t9RFXG_pGhn8pfk3eo5ht1sjKXvnZSrgfvmrORpHY&sni=example.com&flow=xtls-rprx-vision#a")
	s := &Session{}
	data, err := json.Marshal(s.RoadEngine("xray", []*link.Node{n}, 1, 2))
	if err != nil {
		t.Fatal(err)
	}
	if cfg := string(data); !strings.Contains(cfg, `"xtls-rprx-vision-udp443"`) || strings.Contains(cfg, `"sniffing"`) {
		t.Errorf("%s", cfg)
	}
	if n.Vless.Flow != "xtls-rprx-vision" {
		t.Errorf("the node has been changed: %q", n.Vless.Flow)
	}
	for _, set := range []string{
		`{"address":"192.0.2.1","port":443,"id":"` + id + `","flow":"xtls-rprx-vision","encryption":"none"}`,
		`{"vnext":[{"address":"192.0.2.1","port":443,"users":[{"id":"` + id + `","flow":"xtls-rprx-vision","encryption":"none"}]}]}`,
	} {
		var ob map[string]interface{}
		if err := json.Unmarshal([]byte(`{"protocol":"vless","settings":`+set+`}`), &ob); err != nil {
			t.Fatal(err)
		}
		n := &link.Node{Kind: link.KindJSON, JSON: &link.JSONParams{Engine: "xray", Protocol: "vless", Outbound: ob}}
		out := letQUICThrough([]*link.Node{n})[0]
		if got := jsonVlessFlow(out.JSON.Outbound); got != "xtls-rprx-vision-udp443" {
			t.Errorf("%s: %q", set, got)
		}
		if got := jsonVlessFlow(ob); got != "xtls-rprx-vision" {
			t.Errorf("%s: it has been changed: %q", set, got)
		}
	}
}
