package enginecfg

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// The lists go into JSON whole, in their order, a list switched off as rules
// switched off; and come back as they were.
func TestRuleListsToJSONAndBack(t *testing.T) {
	in := RuleLists{
		Direct:    []string{"example.com", "full:one.example.org", "10.0.0.0/8", "geoip:private", "port:8443", "udp:3478", "protocol:bittorrent"},
		Proxy:     []string{"geosite:youtube", "regexp:^api\\.", "tcp:22", "network:udp"},
		Block:     []string{"ads.example.net"},
		BlockOff:  true,
		Order:     []string{"direct", "block", "proxy"},
		ProxyOff:  false,
		DirectOff: false,
	}
	text := RuleListsToJSON(in)
	var rules []map[string]interface{}
	if err := json.Unmarshal([]byte(text), &rules); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, text)
	}
	if got := rules[0]["outboundTag"]; got != "direct" {
		t.Errorf("first rule goes %v, want direct (the lists' order)", got)
	}
	if rules[0]["domain"] == nil || !strings.Contains(text, `"domain:example.com"`) || !strings.Contains(text, `"full:one.example.org"`) {
		t.Errorf("names not written as xray does:\n%s", text)
	}
	if !strings.Contains(text, `"enabled": false`) {
		t.Errorf("the switched-off block list gave rules that are on:\n%s", text)
	}
	// What the connection makes of it: the block list stays out, as it did.
	if c := CheckRulesJSON("", text); c.Error != "" || len(c.Warnings) != 0 {
		t.Errorf("the written rules do not read back cleanly: %+v", c)
	}

	back := RuleListsFromJSON(text)
	if back.Error != "" || len(back.Lost) != 0 {
		t.Fatalf("back: %+v", back)
	}
	want := RuleLists{
		Direct:   []string{"example.com", "full:one.example.org", "10.0.0.0/8", "geoip:private", "port:8443", "udp:3478", "protocol:bittorrent"},
		Proxy:    []string{"geosite:youtube", "regexp:^api\\.", "tcp:22", "network:udp"},
		Block:    []string{"ads.example.net"},
		BlockOff: true,
		Order:    []string{"direct", "block", "proxy"},
	}
	if !reflect.DeepEqual(back.Lists, want) {
		t.Errorf("lists after the round trip:\n%+v\nwant\n%+v", back.Lists, want)
	}

	// Empty lists: no JSON at all.
	if s := RuleListsToJSON(RuleLists{}); s != "" {
		t.Errorf("empty lists gave %q", s)
	}
}

// JSON comes back where a rule says one thing; a rule with two conditions, a
// program or a source port has no line and is reported by number. A bare word
// is xray's "part of a name", kept as such.
func TestRuleListsFromJSON(t *testing.T) {
	text := `[
	  {"domain": ["keyword:tracker", "ads"], "outboundTag": "block"},
	  {"domain": ["domain:example.com"], "port": "443", "outboundTag": "proxy"},
	  {"process": ["steam.exe"], "outboundTag": "direct"},
	  {"network": "tcp,udp", "port": "53", "outboundTag": "direct"},
	  {"ip": ["1.1.1.1"], "outboundTag": "proxy"},
	  {"ip": ["9.9.9.9"], "outboundTag": "proxy", "enabled": false},
	  {"inboundTag": ["x"], "outboundTag": "proxy"},
	  {"network": "udp", "outboundTag": "direct"}
	]`
	got := RuleListsFromJSON(text)
	if got.Error != "" {
		t.Fatal(got.Error)
	}
	if !reflect.DeepEqual(got.Lost, []int{2, 3, 6, 7}) {
		t.Errorf("lost %v, want [2 3 6 7]", got.Lost)
	}
	if !reflect.DeepEqual(got.Lists.Block, []string{`regexp:tracker`, `regexp:ads`}) {
		t.Errorf("block %v", got.Lists.Block)
	}
	if !reflect.DeepEqual(got.Lists.Direct, []string{"port:53", "network:udp"}) {
		t.Errorf("direct %v", got.Lists.Direct)
	}
	if !reflect.DeepEqual(got.Lists.Proxy, []string{"1.1.1.1"}) || got.Lists.ProxyOff {
		t.Errorf("proxy %v off=%v", got.Lists.Proxy, got.Lists.ProxyOff)
	}
	// Block first, then direct (the rules' own order), proxy after.
	if got.Lists.Order != nil && !reflect.DeepEqual(got.Lists.Order, defaultRuleOrder) {
		t.Errorf("order %v, want the default", got.Lists.Order)
	}

	// A list whose every rule is off comes back switched off.
	off := RuleListsFromJSON(`[{"domain": ["domain:a.example"], "outboundTag": "direct", "enabled": false}]`)
	if !off.Lists.DirectOff || !reflect.DeepEqual(off.Lists.Direct, []string{"a.example"}) || len(off.Lost) != 0 {
		t.Errorf("switched-off rules: %+v", off)
	}
	// Proxy rules first: the order says so.
	ord := RuleListsFromJSON(`[{"ip": ["1.1.1.1"], "outboundTag": "proxy"}, {"ip": ["2.2.2.2"], "outboundTag": "direct"}]`)
	if !reflect.DeepEqual(ord.Lists.Order, []string{"proxy", "direct", "block"}) {
		t.Errorf("order %v", ord.Lists.Order)
	}
	// Not rules: an error, nothing carried.
	if r := RuleListsFromJSON(`{"oops":`); r.Error == "" {
		t.Error("broken JSON gave no error")
	}
	// No text: empty lists, nothing lost.
	if r := RuleListsFromJSON(""); r.Error != "" || len(r.Lost) != 0 || r.Lists.Direct != nil {
		t.Errorf("empty text: %+v", r)
	}
}
