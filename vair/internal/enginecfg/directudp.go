package enginecfg

import (
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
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

	mu     sync.Mutex
	owners []UDPOwner
}

// UDPOwner is what the rules have to do with a program's socket, for the relay to
// know: it has a login and an outbound of its own (OwnerTag).
type UDPOwner struct {
	// All of its datagrams go directly, wherever to. Held: those to other addresses
	// than the first are dropped, and with All those that may be another program's.
	// What the relay is asked to look up is looked up as Vair's own, and the rules name
	// programs.
	All, Held bool
	// Programs are patterns of the paths of the programs it may belong to; with Not, of
	// those it may not. The engine takes a port that a program has given back for that
	// program's still, so whose a datagram is has to be asked about each. Nil where the
	// engine knows of the end: behind a proxy.
	Programs []string
	Not      bool
}

// OwnerTag is the outbound for a socket of an owner's, and the end of its login.
func OwnerTag(i int) string { return directUDPTag + "-" + strconv.Itoa(i+1) }

// Owners are those that the configurations made so far have.
func (d *DirectUDP) Owners() []UDPOwner {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.owners)
}

func (d *DirectUDP) owner(o UDPOwner) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, have := range d.owners {
		if reflect.DeepEqual(o, have) {
			return i
		}
	}
	d.owners = append(d.owners, o)
	return len(d.owners) - 1
}

const (
	directUDPTag = "direct-udp"
	ownUDPTag    = "udp-own"
	lookUDPTag   = "udp-look"
)

// OwnerUser is the name the engine gives the relay for a socket of an owner's.
func (s *Session) OwnerUser(i int) string { return s.Hop.User + "-" + strconv.Itoa(i+1) }

// relayDirectUDP puts the relay into a finished sing-box configuration: ahead of
// every rule that sends something out directly the same one for UDP, to the
// relay, and one at the end where the rest goes directly.
func (s *Session) relayDirectUDP(cfg map[string]interface{}) {
	if s.DirectUDP == nil {
		return
	}
	route := cfg["route"].(map[string]interface{})
	rules, _ := route["rules"].([]interface{})
	inbounds, _ := cfg["inbounds"].([]interface{})
	outs, _ := cfg["outbounds"].([]interface{})
	tunnel := slices.ContainsFunc(inbounds, func(in interface{}) bool { return in.(map[string]interface{})["type"] == "tun" })
	free, named := s.programsInRules()
	discord, engines := s.discordVoiceRule(), s.engineCarveOut()
	udp := map[string]interface{}{"network": "udp"}
	// relayed is a rule for the UDP that conditions are about.
	relayed := func(tag string, conditions ...interface{}) interface{} {
		return map[string]interface{}{
			"type": "logical", "mode": "and",
			"rules":    append([]interface{}{udp}, conditions...),
			"outbound": tag,
		}
	}
	relay := func(tag, user string) interface{} {
		return map[string]interface{}{
			"type": "socks", "tag": tag, "network": "udp",
			"server": "127.0.0.1", "server_port": s.DirectUDP.Relay,
			"username": user, "password": s.Hop.Pass,
		}
	}
	relays := []interface{}{relay(directUDPTag, s.Hop.User)}
	used := map[int]bool{}
	of := func(o UDPOwner) string {
		if !tunnel {
			o.Programs, o.Not = nil, false
		}
		i := s.DirectUDP.owner(o)
		if !used[i] {
			used[i] = true
			relays = append(relays, relay(OwnerTag(i), s.OwnerUser(i)))
		}
		return OwnerTag(i)
	}
	// all is for a program that goes directly wherever to.
	all := func(programs []string) string {
		return of(UDPOwner{All: true, Held: len(named) > 0, Programs: programs})
	}
	out := []interface{}{map[string]interface{}{"inbound": []string{ownUDPTag}, "outbound": "direct"}}
	sends := false
	add := func(conditions ...interface{}) {
		sends = true
		with := func(more interface{}) []interface{} { return append(slices.Clone(conditions), more) }
		general := directUDPTag
		if len(named) > 0 {
			if tunnel {
				// Vair's own engines are told apart by the address alone.
				out = append(out, relayed(directUDPTag, with(withoutOutbound(engines))...))
				general = of(UDPOwner{Programs: append(slices.Clone(named), free...), Not: true})
			}
			out = append(out, relayed(of(UDPOwner{Held: true, Programs: named}), with(processes(named, false))...))
		}
		if len(free) > 0 && tunnel {
			out = append(out, relayed(all(free), with(processes(free, false))...))
		} else if len(free) > 0 {
			conditions = with(processes(free, true))
		}
		out = append(out, relayed(general, conditions...))
	}
	for _, raw := range rules {
		if r, _ := raw.(map[string]interface{}); r["outbound"] == "direct" && carriesUDP(r["network"]) {
			switch conditions := withoutOutbound(r); {
			case !namesProgram(r):
				add(conditions)
			case onlyPrograms(r) || reflect.DeepEqual(r, discord):
				// All of the program's traffic goes there, wherever to: there is
				// nothing to tell apart but whose it is. Discord's voice nearly so.
				if !tunnel {
					break
				}
				sends = true
				if reflect.DeepEqual(r, engines) {
					// Not Vair's own engines': a socket of theirs writes to one server.
					out = append(out, relayed(directUDPTag, conditions))
				} else {
					out = append(out, relayed(all(programsOf(r)), conditions))
				}
			default:
				sends = true
				out = append(out, relayed(of(UDPOwner{Held: true, Programs: programsOf(r)}), conditions))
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
	cfg["inbounds"] = append(inbounds,
		singboxInbound("socks", ownUDPTag, "127.0.0.1", s.DirectUDP.Own, s.Hop),
		singboxInbound("socks", lookUDPTag, "127.0.0.1", s.DirectUDP.Look, s.Hop))
	cfg["outbounds"] = append(outs, relays...)
	if log, _ := cfg["log"].(map[string]interface{}); tunnel && len(used) > 0 && log["level"] != "debug" {
		log["level"] = "info" // the relay learns there which port a socket has
	}
}

func withoutOutbound(rule map[string]interface{}) map[string]interface{} {
	rule = maps.Clone(rule)
	delete(rule, "outbound")
	return rule
}

// programsInRules are the programs all of whose traffic goes directly (the apps
// without VPN), and the ones that a rule of the user's JSON sends elsewhere, as
// patterns of paths.
func (s *Session) programsInRules() (free, named []string) {
	add := func(list *[]string, programs []string) {
		for _, p := range programs {
			if pat := ProcessMatchRegex(p); pat != "" {
				*list = append(*list, pat)
			}
		}
	}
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

// programsOf are the patterns of the programs a rule is about.
func programsOf(rule map[string]interface{}) []string {
	if patterns, ok := rule["process_path_regex"].([]string); ok {
		return patterns
	}
	parts, _ := rule["rules"].([]interface{})
	for _, p := range parts {
		m, _ := p.(map[string]interface{})
		if patterns := programsOf(m); patterns != nil {
			return patterns
		}
	}
	return nil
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

var relayedRule = regexp.MustCompile(`(router: match\[\d+\] )network=udp && (.+?)(?: && !?\(?process_path_regex=.*)? => route\(direct-udp[0-9-]*\)`)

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
