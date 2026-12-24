package enginecfg

import "strings"

// The order the three custom rule lists are checked in.
//
// The engines take the first rule that matches, so where a site is on two
// lists, the list checked first decides. That order used to be fixed — block,
// then without VPN, then through VPN — and an exception could not be written:
// "block example.com, except one of its sites", or "everything in this zone
// direct, except this one through the VPN". The order is the user's now.
//
// What stays where it was: the local network, the apps without VPN and the
// DPI-bypass sites keep their place right after the block list, wherever that
// is put. The default is the old fixed order, and with it every configuration
// is the one it was.
//
// Names are looked up the way their traffic goes: the DNS rules come in the same
// order (listDNSRules).

const (
	ruleOrderBlock  = "block"
	ruleOrderDirect = "direct"
	ruleOrderProxy  = "proxy"
)

var defaultRuleOrder = []string{ruleOrderBlock, ruleOrderDirect, ruleOrderProxy}

// ruleOrder is the order the lists are checked in, or the default when Order is
// not an order of exactly these three.
func (s *Session) ruleOrder() []string {
	if s.JSON {
		// The JSON rules keep their own order, ahead of the bypass's sites, and
		// the lists are not applied; what this still decides is the DNS rules,
		// and there the through-VPN names go first, so a name a rule tunnels is
		// never looked up outside.
		return []string{ruleOrderProxy, ruleOrderDirect, ruleOrderBlock}
	}
	return validRuleOrder(s.Order)
}

func validRuleOrder(in []string) []string {
	if len(in) != len(defaultRuleOrder) {
		return defaultRuleOrder
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, k := range in {
		k = strings.ToLower(strings.TrimSpace(k))
		switch k {
		case ruleOrderBlock, ruleOrderDirect, ruleOrderProxy:
		default:
			return defaultRuleOrder
		}
		if seen[k] {
			return defaultRuleOrder
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}
