package enginecfg

import (
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// UDP that goes around the VPN.
//
// The rules choose a route by the first datagram of a program's socket, and both
// engines send the rest after it, whatever their addresses. Where the first one
// went out directly, a later one to an address of the VPN did too, from the
// computer's own address. So the direct route for UDP is Vair's relay
// (internal/directudp), which sends the datagrams to the first address back to
// be sent out, and the ones to any other address back to the rules.

// DirectUDP are the relay's ports on 127.0.0.1: its own, and the two the engine
// listens on for what comes back from it.
type DirectUDP struct {
	Relay int
	// Own is for what leaves directly, Look for what the rules are to be asked
	// about.
	Own, Look int
}

const (
	directUDPTag = "direct-udp"
	// heldUDPTag is the relay too, for a program the rules name: what it is
	// asked to look up would be looked up as Vair's own, so it drops that.
	heldUDPTag = "direct-udp-held"
	ownUDPTag  = "udp-own"
	lookUDPTag = "udp-look"
)

// HeldUser is the name the engine gives the relay for such a program.
func (s *Session) HeldUser() string { return s.Hop.User + "-held" }

// relayDirectUDP puts the relay into a finished sing-box configuration: ahead of
// every rule that sends something out directly the same one for UDP, to the
// relay, and one at the end where the rest goes directly.
func (s *Session) relayDirectUDP(cfg map[string]interface{}) {
	if s.DirectUDP == nil {
		return
	}
	route := cfg["route"].(map[string]interface{})
	rules, _ := route["rules"].([]interface{})
	free, named := s.programsInRules()
	discord := s.discordVoiceRule()
	udp := map[string]interface{}{"network": "udp"}
	// relayed is a rule for the UDP that conditions are about.
	relayed := func(tag string, conditions ...interface{}) interface{} {
		return map[string]interface{}{
			"type": "logical", "mode": "and",
			"rules":    append([]interface{}{udp}, conditions...),
			"outbound": tag,
		}
	}
	out := []interface{}{map[string]interface{}{"inbound": []string{ownUDPTag}, "outbound": "direct"}}
	sends := false
	add := func(conditions ...interface{}) {
		sends = true
		if len(named) > 0 {
			out = append(out, relayed(heldUDPTag, append(slices.Clone(conditions), processes(named, false))...))
		}
		if len(free) > 0 {
			conditions = append(conditions, processes(free, true))
		}
		out = append(out, relayed(directUDPTag, conditions...))
	}
	for _, raw := range rules {
		if r, _ := raw.(map[string]interface{}); r["outbound"] == "direct" && carriesUDP(r["network"]) {
			conditions := maps.Clone(r)
			delete(conditions, "outbound")
			switch {
			case !namesProgram(r):
				add(conditions)
			case onlyPrograms(r) || reflect.DeepEqual(r, discord):
				// All of the program's traffic goes there, wherever to: there is
				// nothing to tell apart. Discord's voice nearly so.
			default:
				sends = true
				out = append(out, relayed(heldUDPTag, conditions))
			}
		}
		out = append(out, raw)
	}
	if route["final"] == "direct" {
		add()
	}
	if !sends {
		return
	}
	route["rules"] = out
	inbounds, _ := cfg["inbounds"].([]interface{})
	cfg["inbounds"] = append(inbounds,
		singboxInbound("socks", ownUDPTag, "127.0.0.1", s.DirectUDP.Own, s.Hop),
		singboxInbound("socks", lookUDPTag, "127.0.0.1", s.DirectUDP.Look, s.Hop))
	outs, _ := cfg["outbounds"].([]interface{})
	relay := func(tag, user string) interface{} {
		return map[string]interface{}{
			"type": "socks", "tag": tag, "network": "udp",
			"server": "127.0.0.1", "server_port": s.DirectUDP.Relay,
			"username": user, "password": s.Hop.Pass,
		}
	}
	cfg["outbounds"] = append(outs, relay(directUDPTag, s.Hop.User), relay(heldUDPTag, s.HeldUser()))
}

// programsInRules are the programs whose sockets the relay does not get, since
// all of their traffic goes directly (the engines, the apps without VPN), and
// the ones that a rule of the user's JSON sends elsewhere, as patterns of paths.
func (s *Session) programsInRules() (free, named []string) {
	add := func(list *[]string, programs []string) {
		for _, p := range programs {
			if pat := ProcessMatchRegex(p); pat != "" {
				*list = append(*list, pat)
			}
		}
	}
	add(&free, s.Engines)
	add(&free, s.DirectApps)
	if !s.JSON {
		return free, nil
	}
	for _, r := range s.JSONRules {
		if len(r.Processes) == 0 {
			continue
		}
		if r.Outbound != "direct" {
			add(&named, r.Processes)
		} else if rule := singboxJSONRule(r); rule != nil && onlyPrograms(rule) {
			add(&free, r.Processes)
		}
	}
	return free, named
}

func processes(patterns []string, not bool) map[string]interface{} {
	r := map[string]interface{}{"process_path_regex": patterns}
	if not {
		r["invert"] = true
	}
	return r
}

var programKeys = []string{"process_name", "process_path", "process_path_regex"}

// namesProgram reports whether a rule has a program among its conditions.
func namesProgram(rule map[string]interface{}) bool {
	for _, k := range programKeys {
		if rule[k] != nil {
			return true
		}
	}
	parts, _ := rule["rules"].([]interface{})
	return slices.ContainsFunc(parts, func(p interface{}) bool {
		m, _ := p.(map[string]interface{})
		return namesProgram(m)
	})
}

// onlyPrograms reports whether a rule has no other condition.
func onlyPrograms(rule map[string]interface{}) bool {
	for k := range rule {
		if k != "outbound" && !slices.Contains(programKeys, k) {
			return false
		}
	}
	return true
}

// carriesUDP reports whether a rule with this "network" is about UDP too.
func carriesUDP(network interface{}) bool {
	switch n := network.(type) {
	case string:
		return strings.Contains(n, "udp")
	case []string:
		return slices.Contains(n, "udp")
	}
	return true
}

// relayDirectUDPXray is relayDirectUDP for a proxy session of xray's, which
// tells no programs apart. The engine's own DNS queries stay as they are.
func (s *Session) relayDirectUDPXray(cfg map[string]interface{}) {
	if s.DirectUDP == nil {
		return
	}
	routing := cfg["routing"].(map[string]interface{})
	rules, _ := routing["rules"].([]interface{})
	out := []interface{}{map[string]interface{}{"type": "field", "inboundTag": []string{ownUDPTag}, "outboundTag": "direct"}}
	for _, raw := range rules {
		if r, _ := raw.(map[string]interface{}); r["outboundTag"] == "direct" && r["inboundTag"] == nil && carriesUDP(r["network"]) {
			r = maps.Clone(r)
			r["network"], r["outboundTag"] = "udp", directUDPTag
			out = append(out, r)
		}
		out = append(out, raw)
	}
	routing["rules"] = out

	inbounds, _ := cfg["inbounds"].([]interface{})
	listen := func(tag string, port int) map[string]interface{} {
		return map[string]interface{}{
			"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "socks",
			"settings": map[string]interface{}{"udp": true, "auth": "password", "accounts": []interface{}{
				map[string]interface{}{"user": s.Hop.User, "pass": s.Hop.Pass}}},
		}
	}
	look := listen(lookUDPTag, s.DirectUDP.Look)
	for _, raw := range inbounds {
		if in, _ := raw.(map[string]interface{}); in["tag"] == "socks" && in["sniffing"] != nil {
			look["sniffing"] = in["sniffing"]
		}
	}
	cfg["inbounds"] = append(inbounds, listen(ownUDPTag, s.DirectUDP.Own), look)
	outs, _ := cfg["outbounds"].([]interface{})
	cfg["outbounds"] = append(outs, map[string]interface{}{
		"tag": directUDPTag, "protocol": "socks",
		"settings": map[string]interface{}{"address": "127.0.0.1", "port": s.DirectUDP.Relay,
			"user": s.Hop.User, "pass": s.Hop.Pass},
	})
}

var relayedRule = regexp.MustCompile(`(router: match\[\d+\] )network=udp && (.+?)(?: && !?\(?process_path_regex=.*)? => route\(direct-udp[a-z-]*\)`)

// RuleOfLogLine undoes what the relay does to a line of an engine's log, for a
// reader that looks for the user's rules in it: the rule for UDP reads as the
// one it stands for. False for a line about what the relay sent back to be sent
// out, which has been in the log once.
func RuleOfLogLine(engine, line string) (string, bool) {
	if !strings.Contains(line, "udp") {
		return line, true
	}
	if strings.Contains(line, "["+ownUDPTag+" ") || strings.Contains(line, "] inbound="+ownUDPTag+" ") {
		return line, false
	}
	if engine == "xray" {
		return strings.Replace(line, " "+directUDPTag+"]", " direct]", 1), true
	}
	return relayedRule.ReplaceAllString(line, "${1}${2} => route(direct)"), true
}
