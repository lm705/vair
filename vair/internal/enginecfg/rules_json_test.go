package enginecfg

import (
	"strings"
	"testing"
)

func TestRulesJSONForBothEngines(t *testing.T) {
	rules, _, err := ParseRulesJSON(`[
	  {"domain": ["domain:a.com", "full:b.com", "regexp:^c\\.", "keyword:dd", "ee", "geosite:cn"], "outboundTag": "direct"},
	  {"domain": ["geosite:category-ads-all"], "outboundTag": "block"},
	  {"ip": ["geoip:private", "1.2.3.0/24"], "port": "80,1000-2000", "network": "tcp", "outboundTag": "proxy"},
	  {"domain": ["domain:x.com"], "ip": ["5.6.7.8"], "outboundTag": "block"},
	  {"process": ["Discord.exe"], "outboundTag": "direct"},
	  {"protocol": ["stun"], "outboundTag": "block"}
	]`)
	if err != nil {
		t.Fatal(err)
	}
	xr := e26ToJSON(xrayJSONRules(rules))
	for _, want := range []string{
		`"domain":["domain:a.com","full:b.com","regexp:^c\\.","keyword:dd","ee","geosite:cn"],"outboundTag":"direct"`,
		`{"domain":["geosite:category-ads-all"],"outboundTag":"block","type":"field"}`,
		`{"ip":["geoip:private","1.2.3.0/24"],"network":"tcp","outboundTag":"proxy","port":"80,1000-2000","type":"field"}`,
	} {
		if !strings.Contains(xr, want) {
			t.Errorf("xray lacks %s:\n%s", want, xr)
		}
	}
	// xray cannot match a program or sniff STUN: those rules are not there.
	if strings.Contains(xr, "Discord") || strings.Contains(xr, "stun") {
		t.Errorf("xray got what it cannot match: %s", xr)
	}
	sb := e26ToJSON(singboxJSONRules(rules))
	for _, want := range []string{
		`{"domain":["b.com"],"domain_keyword":["dd","ee"],"domain_regex":["^c\\."],"domain_suffix":["a.com"],"outbound":"direct"}`,
		`{"ip_cidr":["1.2.3.0/24"],"ip_is_private":true,"network":["tcp"],"outbound":"proxy","port":[80],"port_range":["1000:2000"]}`,
		`{"action":"reject","mode":"and","rules":[{"domain_suffix":["x.com"]},{"ip_cidr":["5.6.7.8"]}],"type":"logical"}`,
		`"process_path_regex":[`,
		`{"action":"reject","protocol":["stun"]}`,
	} {
		if !strings.Contains(sb, want) {
			t.Errorf("sing-box lacks %s:\n%s", want, sb)
		}
	}
	// geosite: is xray's: a rule left with nothing to match is not in sing-box.
	if strings.Contains(sb, "category-ads") || strings.Count(sb, `"action":"reject"`) != 2 {
		t.Errorf("sing-box took a geosite-only rule: %s", sb)
	}
}

func TestRulesJSONIsRead(t *testing.T) {
	text := `[
	  {"remarks": "ads", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
	  {"network": "udp", "port": 443, "outboundTag": "block"},
	  {"protocol": ["bittorrent"], "outboundTag": "direct", "enabled": true},
	  {"domain": ["domain:example.com"], "outboundTag": "proxy"},
	  {"domain": ["x.com"], "outboundTag": "proxy", "enabled": false},
	  {"inboundTag": ["api"], "outboundTag": "api"},
	  {"domain": ["a.com"], "outboundTag": "some-balancer"},
	  {"outboundTag": "direct"},
	  {"port": "0", "outboundTag": "direct"},
	  "not a rule"
	]`
	rules, warnings, err := ParseRulesJSON(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 4 || rules[1].Port != "443" || rules[1].Network != "udp" || rules[0].Name != "rule 1 (ads)" {
		t.Fatalf("rules: %+v", rules)
	}
	w := strings.Join(warnings, "\n")
	for _, want := range []string{"rule 6: inboundTag not supported", `rule 7: outboundTag "some-balancer"`, "rule 8: no condition", "rule 9: port", "rule 10: not an object"} {
		if !strings.Contains(w, want) {
			t.Errorf("warnings lack %q:\n%s", want, w)
		}
	}
	// A whole xray routing section is taken too; text that is not rules is an error.
	if rs, _, err := ParseRulesJSON(`{"domainStrategy": "AsIs", "rules": [{"ip": ["10.0.0.0/8"], "outboundTag": "direct"}]}`); err != nil || len(rs) != 1 {
		t.Errorf("routing section: %v %v", rs, err)
	}
	for _, bad := range []string{`{"a": 1}`, `[1,`, `"x"`} {
		if c := CheckRulesJSON("", bad); c.Error == "" {
			t.Errorf("%s: no error", bad)
		}
	}
	if c := CheckRulesJSON("", text); c.Rules != 4 || len(c.Warnings) != 5 {
		t.Errorf("check: %+v", c)
	}
}

// An entry neither engine starts on is left out of its rule, which stands
// without it; a rule whose condition is gone goes with it, or it would match
// everything.
func TestRulesJSONLeavesOutBrokenEntries(t *testing.T) {
	rules, warnings, err := ParseRulesJSON(`[
	  {"domain": ["regexp:([", "a.com", "domain:", "domain:*.Example.com", "FULL:пример.рф", "regexp:^ok$", "Geosite:cn"], "outboundTag": "direct"},
	  {"ip": ["1.2.3.999", "10.0.0.0/33", "[2001:db8::1]", "GeoIP:ru", "!10.0.0.0/8"], "outboundTag": "proxy"},
	  {"ip": ["example.com"], "port": 443, "outboundTag": "block"},
	  {"domain": ["regexp:(?!x)"], "outboundTag": "block"}
	]`)
	if err != nil || len(rules) != 2 {
		t.Fatalf("rules %+v, err %v", rules, err)
	}
	if got := strings.Join(rules[0].Domains, " "); got != "a.com domain:example.com full:xn--e1afmkfd.xn--p1ai regexp:^ok$ geosite:cn" {
		t.Errorf("domains: %s", got)
	}
	if got := strings.Join(rules[1].IPs, " "); got != "2001:db8::1 geoip:ru !10.0.0.0/8" {
		t.Errorf("addresses: %s", got)
	}
	if len(warnings) != 6 {
		t.Errorf("%d warnings: %s", len(warnings), strings.Join(warnings, "\n"))
	}
}
