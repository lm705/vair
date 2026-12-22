package enginecfg

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// The custom rules carried between their two forms. Settings shows the three
// lists or the JSON rules, never both at work; switching from one to the other
// writes what the first holds into the second, so the rules typed in one are
// there in the other.
//
// The lists go into JSON whole: per list, in the order the lists are checked,
// a rule for its names, one for its addresses, and one for each kind of
// connection condition (ports, ports of one network, a network, protocols); a
// list switched off gives rules switched off ("enabled": false).
//
// JSON comes back into the lists where a rule says one thing: names, or
// addresses, or ports (of a network), or a network, or protocols. A rule with
// two of them — names AND a port — has no line in the lists, which match each
// line alone; neither has one with a program, a source port, or one that
// cannot be read. Those are reported by number and stay out. A rule switched
// off comes back only with its list's switch: the lists switch off a list,
// not a line. The order the lists are checked in is the order their rules
// first appear.

// RuleLists are the three custom lists with their switches and their order,
// as Settings holds them.
type RuleLists struct {
	Direct    []string `json:"direct"`
	Proxy     []string `json:"proxy"`
	Block     []string `json:"block"`
	DirectOff bool     `json:"direct_off"`
	ProxyOff  bool     `json:"proxy_off"`
	BlockOff  bool     `json:"block_off"`
	// Order is the order the lists are checked in; empty is the default one.
	Order []string `json:"order"`
}

// RulesFromJSON is the JSON rules written back into the lists.
type RulesFromJSON struct {
	Lists RuleLists `json:"lists"`
	// Lost are the numbers of the rules the lists cannot hold.
	Lost []int `json:"lost,omitempty"`
	// Error: the text is not rules at all, and nothing was carried.
	Error string `json:"error,omitempty"`
}

// jsonRuleText is one rule as written into the JSON: the fields in the order
// people read them.
type jsonRuleText struct {
	Domain   []string `json:"domain,omitempty"`
	IP       []string `json:"ip,omitempty"`
	Network  string   `json:"network,omitempty"`
	Port     string   `json:"port,omitempty"`
	Protocol []string `json:"protocol,omitempty"`
	Outbound string   `json:"outboundTag"`
	Enabled  *bool    `json:"enabled,omitempty"`
}

// RuleListsToJSON writes the lists as JSON rules; "" when they hold nothing.
// A line the lists would not apply (one that cannot be read) is left out, as
// the lists leave it out.
func RuleListsToJSON(l RuleLists) string {
	var out []jsonRuleText
	for _, which := range validRuleOrder(l.Order) {
		entries, off := l.Block, l.BlockOff
		switch which {
		case ruleOrderDirect:
			entries, off = l.Direct, l.DirectOff
		case ruleOrderProxy:
			entries, off = l.Proxy, l.ProxyOff
		}
		var names, addrs, ports, tcp, udp, protos, nets []string
		for _, e := range entries {
			m, err := ParseRule(e)
			if err != nil {
				continue
			}
			switch m.Kind {
			case "port":
				ports = append(ports, m.ports)
			case "netport":
				if m.network == "tcp" {
					tcp = append(tcp, m.ports)
				} else {
					udp = append(udp, m.ports)
				}
			case "network":
				nets = append(nets, m.network)
			case "protocol":
				protos = append(protos, m.protocol)
			default:
				if m.xrayIP {
					addrs = append(addrs, m.xray)
				} else {
					names = append(names, m.xray)
				}
			}
		}
		add := func(r jsonRuleText) {
			r.Outbound = which
			if off {
				f := false
				r.Enabled = &f
			}
			out = append(out, r)
		}
		if names = uniqueStrings(names); len(names) > 0 {
			add(jsonRuleText{Domain: names})
		}
		if addrs = uniqueStrings(addrs); len(addrs) > 0 {
			add(jsonRuleText{IP: addrs})
		}
		if len(ports) > 0 {
			add(jsonRuleText{Port: joinRulePorts(ports)})
		}
		if len(tcp) > 0 {
			add(jsonRuleText{Network: "tcp", Port: joinRulePorts(tcp)})
		}
		if len(udp) > 0 {
			add(jsonRuleText{Network: "udp", Port: joinRulePorts(udp)})
		}
		for _, n := range uniqueStrings(nets) {
			add(jsonRuleText{Network: n})
		}
		if protos = uniqueStrings(protos); len(protos) > 0 {
			add(jsonRuleText{Protocol: protos})
		}
	}
	if len(out) == 0 {
		return ""
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

// RuleListsFromJSON writes the JSON rules back into the lists.
func RuleListsFromJSON(text string) RulesFromJSON {
	all, bad, _, err := parseRulesJSONAll(text)
	if err != nil {
		return RulesFromJSON{Error: err.Error()}
	}
	res := RulesFromJSON{Lost: append([]int(nil), bad...)}
	type list struct {
		on, off       []string
		onNum, offNum []int
	}
	lists := map[string]*list{ruleOrderBlock: {}, ruleOrderDirect: {}, ruleOrderProxy: {}}
	var order []string
	seen := map[string]bool{}
	for _, r := range all {
		lines, ok := jsonRuleLines(r)
		if !ok {
			res.Lost = append(res.Lost, r.Num)
			continue
		}
		l := lists[r.Outbound]
		if r.Off {
			l.off, l.offNum = append(l.off, lines...), append(l.offNum, r.Num)
		} else {
			l.on, l.onNum = append(l.on, lines...), append(l.onNum, r.Num)
		}
		if !seen[r.Outbound] {
			seen[r.Outbound] = true
			order = append(order, r.Outbound)
		}
	}
	pick := func(l *list) (lines []string, off bool) {
		switch {
		case len(l.on) > 0:
			// The ones switched off beside them have no place: the lists
			// switch off a whole list.
			res.Lost = append(res.Lost, l.offNum...)
			return uniqueStrings(l.on), false
		case len(l.off) > 0:
			return uniqueStrings(l.off), true
		}
		return nil, false
	}
	res.Lists.Block, res.Lists.BlockOff = pick(lists[ruleOrderBlock])
	res.Lists.Direct, res.Lists.DirectOff = pick(lists[ruleOrderDirect])
	res.Lists.Proxy, res.Lists.ProxyOff = pick(lists[ruleOrderProxy])
	for _, k := range defaultRuleOrder {
		if !seen[k] {
			order = append(order, k)
		}
	}
	if strings.Join(order, ",") != strings.Join(defaultRuleOrder, ",") {
		res.Lists.Order = order
	}
	sort.Ints(res.Lost)
	res.Lost = uniqueInts(res.Lost)
	return res
}

// jsonRuleLines is one JSON rule as lines of a list, or false when the lists
// cannot say what it says.
func jsonRuleLines(r JSONRule) ([]string, bool) {
	if len(r.Processes) > 0 || r.SourcePort != "" {
		return nil, false
	}
	kinds := 0
	for _, has := range []bool{len(r.Domains) > 0, len(r.IPs) > 0, len(r.Protocols) > 0, r.Port != "" || r.Network != ""} {
		if has {
			kinds++
		}
	}
	if kinds != 1 {
		return nil, false
	}
	var out []string
	// A line is kept only if the lists read it as they are meant to.
	keep := func(line string) bool {
		if _, err := ParseRule(line); err != nil {
			return false
		}
		out = append(out, line)
		return true
	}
	switch {
	case len(r.Domains) > 0:
		for _, d := range r.Domains {
			lower := strings.ToLower(d)
			var line string
			switch {
			case strings.HasPrefix(lower, "domain:"):
				line = strings.TrimSpace(d[len("domain:"):]) // a plain line is a domain with its subdomains
			case strings.HasPrefix(lower, "full:"), strings.HasPrefix(lower, "regexp:"), strings.HasPrefix(lower, "geosite:"):
				line = d
			case strings.HasPrefix(lower, "keyword:"):
				line = "regexp:" + regexp.QuoteMeta(strings.TrimSpace(d[len("keyword:"):]))
			case strings.HasPrefix(lower, "ext:"), strings.HasPrefix(lower, "ext-domain:"), strings.HasPrefix(lower, "dotless:"), strings.HasPrefix(lower, "!"):
				return nil, false
			default:
				// xray reads a bare word as part of a name; the lists read
				// it as a domain — the expression says what xray does.
				line = "regexp:" + regexp.QuoteMeta(strings.TrimSpace(d))
			}
			if !keep(line) {
				return nil, false
			}
		}
	case len(r.IPs) > 0:
		for _, ip := range r.IPs {
			lower := strings.ToLower(ip)
			if !(strings.HasPrefix(lower, "geoip:") || isIPOrCIDR(ip)) || !keep(ip) {
				return nil, false
			}
		}
	case len(r.Protocols) > 0:
		for _, p := range r.Protocols {
			if !keep("protocol:" + strings.ToLower(strings.TrimSpace(p))) {
				return nil, false
			}
		}
	default:
		switch r.Network {
		case "":
			keep("port:" + r.Port)
		case "tcp", "udp":
			if r.Port == "" {
				keep("network:" + r.Network)
			} else {
				keep(r.Network + ":" + r.Port)
			}
		default: // both networks
			if r.Port == "" {
				keep("network:tcp")
				keep("network:udp")
			} else {
				keep("port:" + r.Port)
			}
		}
		if len(out) == 0 {
			return nil, false
		}
	}
	return out, true
}

// joinRulePorts puts several port lines together as one port condition.
func joinRulePorts(parts []string) string {
	joined := strings.Join(parts, ",")
	if p, err := cleanRulePorts(joined); err == nil {
		return p
	}
	return joined
}

func uniqueInts(in []int) []int {
	var out []int
	for i, n := range in {
		if i == 0 || n != in[i-1] {
			out = append(out, n)
		}
	}
	return out
}
