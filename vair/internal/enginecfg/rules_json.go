package enginecfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"vair/internal/link"
)

// Custom rules as JSON, the way xray and v2rayN write them.
//
// With the switch on, the three custom lists and their order step aside, and
// an array of xray routing rules takes their place, checked top to bottom —
// the first that matches decides — ahead of the DPI-bypass sites, the local
// network, the apps without VPN and the mode's own rules:
//
//	[
//	  {"domain": ["geosite:category-ads-all"], "outboundTag": "block"},
//	  {"network": "udp", "port": "443", "outboundTag": "block"},
//	  {"protocol": ["bittorrent"], "outboundTag": "direct"},
//	  {"domain": ["domain:example.com"], "outboundTag": "proxy"}
//	]
//
// Read: domain, ip, port, sourcePort, network, protocol, process (sing-box
// only), outboundTag (proxy, direct or block), and enabled; remarks, type and
// ruleTag are names, not conditions. A rule with a condition not read here
// (inboundTag, user, attrs, …) or another outboundTag is left out rather than
// applied with a condition missing — that would make it match more than it
// says. An object {"rules": [...]} — a whole xray routing section — is taken
// too.
//
// The two engines read the same rule. xray gets it nearly as written. sing-box
// gets its own fields: domain:, full:, regexp:, keyword: and a bare word (a
// substring, as in xray) as domain_suffix, domain, domain_regex and
// domain_keyword; an address or CIDR as ip_cidr; geoip:private as
// ip_is_private. geosite: and geoip: categories live in xray's databases and
// are not in sing-box's configuration: a rule left with nothing to match on is
// left out there. xray ANDs every condition of a rule; sing-box ORs a rule's
// domains with its addresses, so a rule with both becomes a logical AND.
//
// Names are looked up the way their traffic goes: a rule that matches only by
// domain feeds the DNS rules as the lists did, a through-VPN one ahead of a
// without-VPN one (dnsRuleOrder).

// JSONRule is one rule of the JSON, read.
type JSONRule struct {
	Outbound   string // proxy | direct | block
	Domains    []string
	IPs        []string
	Port       string
	SourcePort string
	Network    string
	Protocols  []string
	Processes  []string
	Name       string
	// Num is the rule's place in the array, from 1; Off marks one written
	// with "enabled": false.
	Num int
	Off bool
}

// jsonRuleKnown are the keys read from a rule; jsonRuleNames are names only.
var (
	jsonRuleKnown = map[string]bool{"domain": true, "ip": true, "port": true, "sourcePort": true,
		"network": true, "protocol": true, "process": true, "outboundTag": true, "enabled": true}
	jsonRuleNames = map[string]bool{"remarks": true, "type": true, "ruleTag": true, "id": true, "locked": true}
)

// ParseRulesJSON reads the text of the JSON rules. An error is for text that
// is not rules at all; a rule that cannot be applied is a warning and is left
// out, and so is a rule switched off.
func ParseRulesJSON(text string) (rules []JSONRule, warnings []string, err error) {
	all, _, warnings, err := parseRulesJSONAll(text)
	for _, r := range all {
		if !r.Off {
			rules = append(rules, r)
		}
	}
	return rules, warnings, err
}

// parseRulesJSONAll is ParseRulesJSON with the rules switched off kept, marked
// Off. bad are the numbers of the rules that cannot be read whole, on or off; the
// warnings are for the ones that are on, as a connection reports them.
func parseRulesJSONAll(text string) (rules []JSONRule, bad []int, warnings []string, err error) {
	t := strings.TrimSpace(text)
	if t == "" {
		return nil, nil, nil, nil
	}
	var v interface{}
	if err := json.Unmarshal([]byte(t), &v); err != nil {
		return nil, nil, nil, fmt.Errorf("not JSON: %v", err)
	}
	if obj, ok := v.(map[string]interface{}); ok {
		v = obj["rules"]
	}
	list, ok := v.([]interface{})
	if !ok {
		return nil, nil, nil, fmt.Errorf("expected an array of rules")
	}
	for i, item := range list {
		m, ok := item.(map[string]interface{})
		if !ok {
			bad = append(bad, i+1)
			warnings = append(warnings, fmt.Sprintf("rule %d: not an object, left out", i+1))
			continue
		}
		name := fmt.Sprintf("rule %d", i+1)
		if r := strings.TrimSpace(link.JSONStr(m["remarks"])); r != "" {
			name += " (" + r + ")"
		}
		e, set := m["enabled"]
		off := set && !link.JSONBool(e)
		warn := func(w string) {
			bad = append(bad, i+1)
			if !off {
				warnings = append(warnings, w)
			}
		}
		var unknown []string
		for k := range m {
			if !jsonRuleKnown[k] && !jsonRuleNames[k] {
				unknown = append(unknown, k)
			}
		}
		if len(unknown) > 0 {
			warn(fmt.Sprintf("%s: %s not supported, left out", name, strings.Join(unknown, ", ")))
			continue
		}
		r := JSONRule{Name: name, Num: i + 1, Off: off}
		switch out := strings.ToLower(strings.TrimSpace(link.JSONStr(m["outboundTag"]))); out {
		case "proxy", "direct", "block":
			r.Outbound = out
		default:
			warn(fmt.Sprintf("%s: outboundTag %q — only proxy, direct and block exist here, left out", name, out))
			continue
		}
		// One entry that cannot be matched is left out, and the rule stands
		// without it: narrower than written, never wider. xray does not start
		// on such an entry, and neither does sing-box.
		usable := func(field string, read func(string) (string, error)) []string {
			var out []string
			for _, v := range jsonStrings(m[field]) {
				c, err := read(v)
				if err != nil {
					warn(fmt.Sprintf("%s: %s %q: %v, left out", name, field, v, err))
					continue
				}
				out = append(out, c)
			}
			return out
		}
		r.Domains = usable("domain", jsonRuleDomain)
		r.IPs = usable("ip", jsonRuleIP)
		if len(r.Domains) == 0 && len(jsonStrings(m["domain"])) > 0 || len(r.IPs) == 0 && len(jsonStrings(m["ip"])) > 0 {
			continue // a condition of its own is gone, and named above
		}
		r.Protocols = jsonStrings(m["protocol"])
		r.Processes = jsonStrings(m["process"])
		var perr error
		if r.Port, perr = jsonRulePorts(m["port"]); perr != nil {
			warn(fmt.Sprintf("%s: port: %v, left out", name, perr))
			continue
		}
		if r.SourcePort, perr = jsonRulePorts(m["sourcePort"]); perr != nil {
			warn(fmt.Sprintf("%s: sourcePort: %v, left out", name, perr))
			continue
		}
		switch n := strings.ToLower(strings.ReplaceAll(link.JSONStr(m["network"]), " ", "")); n {
		case "", "tcp", "udp", "tcp,udp", "udp,tcp":
			r.Network = n
		default:
			warn(fmt.Sprintf("%s: network %q, left out", name, n))
			continue
		}
		for _, p := range r.Protocols {
			if !ruleProtocols[strings.ToLower(p)] && !off {
				warnings = append(warnings, fmt.Sprintf("%s: protocol %q is not one the engines sniff", name, p))
			}
		}
		if len(r.Domains)+len(r.IPs)+len(r.Protocols)+len(r.Processes) == 0 && r.Port == "" && r.SourcePort == "" && r.Network == "" {
			warn(fmt.Sprintf("%s: no condition at all — it would match everything; left out", name))
			continue
		}
		rules = append(rules, r)
	}
	return rules, bad, warnings, nil
}

// jsonRulePrefixes are the kinds of a domain and of an address entry.
var jsonRulePrefixes = []string{"domain:", "full:", "regexp:", "keyword:", "dotless:", "geosite:", "geoip:", "ext:", "ext-domain:", "ext-ip:"}

// jsonRuleKind takes an entry apart into its kind, in the lower case xray reads
// it in, and its value.
func jsonRuleKind(v string) (kind, value string) {
	for _, p := range jsonRulePrefixes {
		if len(v) >= len(p) && strings.EqualFold(v[:len(p)], p) {
			return p, strings.TrimSpace(v[len(p):])
		}
	}
	return "", v
}

// jsonRuleDomain is one entry of a rule's domains as the engines get it, or what
// is wrong with it. A site is cleaned the way the lists clean theirs, so a name
// in other letters matches its form on the wire.
func jsonRuleDomain(v string) (string, error) {
	kind, value := jsonRuleKind(v)
	if value == "" && kind != "dotless:" { // that one is "any name without dots"
		return "", errors.New("empty") // it would match every name
	}
	switch kind {
	case "regexp:":
		if _, err := regexp.Compile(value); err != nil {
			return "", err
		}
	case "domain:", "full:":
		host, err := cleanRuleHost(value)
		if err != nil {
			return "", errors.New("not a domain name")
		}
		value = host
	case "geoip:", "ext-ip:":
		return "", errors.New("an address category")
	}
	return kind + value, nil
}

// jsonRuleIP is the same for one of a rule's addresses.
func jsonRuleIP(v string) (string, error) {
	not := ""
	if strings.HasPrefix(v, "!") {
		not, v = "!", strings.TrimSpace(v[1:])
	}
	kind, value := jsonRuleKind(v)
	switch kind {
	case "geoip:", "ext:", "ext-ip:":
		if value == "" {
			return "", errors.New("empty")
		}
		return not + kind + value, nil
	}
	if a := strings.Trim(v, "[]"); isIPOrCIDR(a) {
		return not + a, nil
	}
	return "", errors.New("not an IP address or a CIDR")
}

func jsonStrings(v interface{}) []string {
	var out []string
	switch x := v.(type) {
	case []interface{}:
		for _, e := range x {
			if s := strings.TrimSpace(link.JSONStr(e)); s != "" {
				out = append(out, s)
			}
		}
	case string:
		for _, s := range strings.Split(x, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// jsonRulePorts reads a port condition written as a number or as xray's
// "443,1000-2000".
func jsonRulePorts(v interface{}) (string, error) {
	switch x := v.(type) {
	case nil:
		return "", nil
	case float64:
		return cleanRulePorts(strconv.Itoa(int(x)))
	case json.Number:
		return cleanRulePorts(x.String())
	case string:
		if strings.TrimSpace(x) == "" {
			return "", nil
		}
		return cleanRulePorts(x)
	}
	return "", errRulePort
}

// xrayJSONRules is the rules for xray, nearly as written.
func xrayJSONRules(rules []JSONRule) []interface{} {
	var out []interface{}
	for _, r := range rules {
		m := map[string]interface{}{"type": "field", "outboundTag": r.Outbound}
		if len(r.Domains) > 0 {
			m["domain"] = r.Domains
		}
		if len(r.IPs) > 0 {
			m["ip"] = r.IPs
		}
		if r.Port != "" {
			m["port"] = r.Port
		}
		if r.SourcePort != "" {
			m["sourcePort"] = r.SourcePort
		}
		if r.Network != "" {
			m["network"] = r.Network
		}
		if len(r.Protocols) > 0 {
			var ps []string
			for _, p := range r.Protocols {
				if xrayRuleProtocols[strings.ToLower(p)] {
					ps = append(ps, strings.ToLower(p))
				}
			}
			if len(ps) == 0 {
				continue // nothing xray can sniff: the rule cannot match there
			}
			m["protocol"] = ps
		}
		if len(r.Processes) > 0 {
			continue // xray matches no programs: the condition cannot hold there
		}
		out = append(out, m)
	}
	return out
}

// singboxJSONRule is one rule for sing-box, or nil when nothing of it can be
// matched there.
func singboxJSONRule(r JSONRule) map[string]interface{} {
	dom := map[string][]string{}
	for _, d := range r.Domains {
		lower := strings.ToLower(d)
		switch {
		case strings.HasPrefix(lower, "domain:"):
			dom["domain_suffix"] = append(dom["domain_suffix"], strings.TrimPrefix(lower, "domain:"))
		case strings.HasPrefix(lower, "full:"):
			dom["domain"] = append(dom["domain"], strings.TrimPrefix(lower, "full:"))
		case strings.HasPrefix(lower, "regexp:"):
			dom["domain_regex"] = append(dom["domain_regex"], d[len("regexp:"):])
		case strings.HasPrefix(lower, "keyword:"):
			dom["domain_keyword"] = append(dom["domain_keyword"], strings.TrimPrefix(lower, "keyword:"))
		case strings.HasPrefix(lower, "dotless:"): // a name without dots that holds this
			dom["domain_regex"] = append(dom["domain_regex"], `^[^.]*`+regexp.QuoteMeta(strings.TrimPrefix(lower, "dotless:"))+`[^.]*$`)
		case strings.HasPrefix(lower, "geosite:"), strings.HasPrefix(lower, "ext:"), strings.HasPrefix(lower, "ext-domain:"):
			// xray's databases: not in sing-box's configuration.
		default:
			dom["domain_keyword"] = append(dom["domain_keyword"], lower) // xray: a bare word is a substring
		}
	}
	ipPart := map[string]interface{}{}
	var cidrs []string
	for _, ip := range r.IPs {
		lower := strings.ToLower(ip)
		switch {
		case lower == "geoip:private":
			ipPart["ip_is_private"] = true
		case strings.HasPrefix(lower, "geoip:"), strings.HasPrefix(lower, "ext:"):
		case isIPOrCIDR(ip):
			cidrs = append(cidrs, ip)
		}
	}
	if len(cidrs) > 0 {
		ipPart["ip_cidr"] = cidrs
	}
	// A rule that named domains or addresses and has none left here would
	// match more than it says without them.
	if len(r.Domains) > 0 && len(dom) == 0 || len(r.IPs) > 0 && len(ipPart) == 0 {
		return nil
	}
	rest := map[string]interface{}{}
	if r.Port != "" {
		ports, ranges := singboxPorts(r.Port)
		if len(ports) > 0 {
			rest["port"] = ports
		}
		if len(ranges) > 0 {
			rest["port_range"] = ranges
		}
	}
	if r.SourcePort != "" {
		ports, ranges := singboxPorts(r.SourcePort)
		if len(ports) > 0 {
			rest["source_port"] = ports
		}
		if len(ranges) > 0 {
			rest["source_port_range"] = ranges
		}
	}
	if r.Network != "" && r.Network != "tcp,udp" && r.Network != "udp,tcp" {
		rest["network"] = []string{r.Network}
	}
	if len(r.Protocols) > 0 {
		var ps []string
		for _, p := range r.Protocols {
			ps = append(ps, strings.ToLower(p))
		}
		rest["protocol"] = ps
	}
	if len(r.Processes) > 0 {
		var pats []string
		for _, p := range r.Processes {
			if pat := ProcessMatchRegex(p); pat != "" {
				pats = append(pats, pat)
			}
		}
		rest["process_path_regex"] = pats
	}
	var rule map[string]interface{}
	if len(dom) > 0 && len(ipPart) > 0 {
		// Domains AND addresses, as xray reads one rule.
		d := map[string]interface{}{}
		for k, v := range dom {
			d[k] = v
		}
		for k, v := range rest {
			d[k] = v
		}
		rule = map[string]interface{}{"type": "logical", "mode": "and", "rules": []interface{}{d, ipPart}}
	} else {
		rule = rest
		for k, v := range dom {
			rule[k] = v
		}
		for k, v := range ipPart {
			rule[k] = v
		}
	}
	if r.Outbound == "block" {
		rule["action"] = "reject"
	} else {
		rule["outbound"] = r.Outbound
	}
	return rule
}

func singboxJSONRules(rules []JSONRule) []interface{} {
	var out []interface{}
	for _, r := range rules {
		if m := singboxJSONRule(r); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// jsonRulesDNSLists are the names the DNS rules resolve like the lists did:
// from rules that match by domain alone, in the list syntax (keyword and
// category entries have no DNS rule and fall to the default — through the
// tunnel when leak protection is on).
func jsonRulesDNSLists(rules []JSONRule) (direct, proxy []string) {
	for _, r := range rules {
		if r.Outbound == "block" || len(r.Domains) == 0 || len(r.IPs) > 0 || r.Port != "" ||
			r.SourcePort != "" || r.Network != "" || len(r.Protocols) > 0 || len(r.Processes) > 0 {
			continue
		}
		for _, d := range r.Domains {
			lower := strings.ToLower(d)
			if !(strings.HasPrefix(lower, "domain:") || strings.HasPrefix(lower, "full:") || strings.HasPrefix(lower, "regexp:")) {
				continue
			}
			if r.Outbound == "direct" {
				direct = append(direct, d)
			} else {
				proxy = append(proxy, d)
			}
		}
	}
	return direct, proxy
}

// RulesJSONCheck is the settings screen's answer for the JSON rules as typed.
type RulesJSONCheck struct {
	Rules    int      `json:"rules"`
	Error    string   `json:"error,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// CheckRulesJSON reads the text the way a connection will; dir is the folder of
// xray's databases.
func CheckRulesJSON(dir, text string) RulesJSONCheck {
	rules, warnings, err := ParseRulesJSON(text)
	if err != nil {
		return RulesJSONCheck{Error: err.Error()}
	}
	for _, r := range rules {
		for _, v := range append(append([]string(nil), r.Domains...), r.IPs...) {
			if geoMissing(dir, v) {
				warnings = append(warnings, fmt.Sprintf("%s: %s is not in xray's databases, left out", r.Name, v))
			}
		}
	}
	return RulesJSONCheck{Rules: len(rules), Warnings: warnings}
}
