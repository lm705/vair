package enginecfg

import (
	"net/netip"
	"vair/internal/link"
)

// Logf receives the few lines the building has to say (a setting that cannot be
// used, a rule set that is not there). core points it at its log; a program
// that does not, says nothing.
var Logf = func(level, format string, args ...interface{}) {}

// Options is what the settings decide about any configuration, a test's one
// included: how a server is dialled and how much the engine writes to its log.
type Options struct {
	// Fingerprint is the browser whose ClientHello is copied when a link names
	// none (or one the engine does not know).
	Fingerprint string
	// Mux is how many connections share one to the server; 0 is off (mux.go).
	Mux int
	// IPv6 is IPv6Blocked, IPv6Tunnel or IPv6Direct (tunaddr.go).
	IPv6 string
	// RemoteDNS is the setting as written: the server the names behind the VPN
	// are asked of, through it.
	RemoteDNS string
	// The engines' log levels, in each one's own words.
	XrayLog    string
	SingboxLog string
	// ServerLog is the level of a sing-box behind a tunnel (SingboxBehindTUN),
	// which chooses no routes: the rule counters want nothing of it.
	ServerLog string
}

// Login is a user name and a password; without a user a listener is open.
type Login struct{ User, Pass string }

// Share is where a tunnel's proxy for the other devices of the network listens.
type Share struct {
	Bind                string
	HTTPPort, SOCKSPort int
}

// Session is everything a connection's configurations are built from besides
// the servers: a snapshot of the settings and of what the machine answered,
// taken once by the caller. The builders read nothing else — no setting can
// change halfway through a configuration, and two configurations of one
// connection cannot disagree.
type Session struct {
	Options

	// Mode is the routing mode: proxy_all, bypass_countries, only_blocked,
	// only_blocked_cn or only_selected.
	Mode string
	// Countries are the ones bypass_countries leaves direct (ru, cn, ir, kz).
	Countries []string
	// Block, Direct and Proxy are the custom lists, empty when switched off;
	// Order is the order they are checked in (rule_order.go).
	Block, Direct, Proxy []string
	Order                []string
	// JSON: the JSON rules stand in for the three lists, even when there are
	// none of them (rules_json.go).
	JSON      bool
	JSONRules []JSONRule
	// DirectApps are the programs that go around the tunnel.
	DirectApps []string
	// BypassSites are the DPI bypass's sites while it runs. They go out
	// directly, where the bypass acts on them.
	BypassSites []string
	// FallenSites are sites of the bypass it does not open for now: they go
	// through the VPN in every mode (bypassrules.go).
	FallenSites []string
	// AllowLAN lets the private addresses past the tunnel.
	AllowLAN bool
	// CheckURL is what the live connection is checked with, CheckIPHost the
	// service that says which address the sites see. Both go through the VPN.
	CheckURL    string
	CheckIPHost string
	// RuleSetDir is the folder with the rule sets and lists of the modes;
	// ListFiles are the "through VPN (URL)" lists, downloaded.
	RuleSetDir string
	ListFiles  []string
	// Engines are the engines' own binaries, which never go through the tunnel.
	Engines []string

	// LeakProtection resolves the tunnelled names through the tunnel, FakeIP
	// answers them with placeholders.
	LeakProtection bool
	FakeIP         bool
	// FakeIPPart numbers the sessions: which part of the placeholders this one
	// hands out (fakeIPPart).
	FakeIPPart uint32
	// DirectDNS and BypassDNS are the settings as written.
	DirectDNS, BypassDNS string
	StaticHosts          map[string]string
	// IndependentCache: this sing-box still wants to be told to keep the
	// answers of its servers apart.
	IndependentCache bool
	// AutoRedirect: the tunnel takes the computer's traffic by rules in the kernel
	// (Linux), and what goes to the server can be left to the kernel.
	AutoRedirect bool
	// ServerFiles is the folder with the files of a tunnel that say which server
	// it leads to (ServerFiles). "" has it all in the
	// configuration.
	ServerFiles string
	// EngineResolves: a proxy session's engine asks for the names of what it
	// sends out directly itself, and not through the system (xraydns.go).
	// SystemDNS are the system's resolvers, for it to ask, and for sing-box to be
	// kept off some of them (systemDNSServer); nil where the program does not
	// read them.
	EngineResolves bool
	SystemDNS      []string
	// SearchDomains are the endings the system tries after a name it did not
	// find (searchdomains.go).
	SearchDomains []string

	// TunnelIPv6: the tunnel's interface takes an IPv6 address. HostIPv6: this
	// machine has an IPv6 address of its own to send from.
	TunnelIPv6 bool
	HostIPv6   bool
	MTU        int
	Stack      string

	// Shared: the machine's network card passes other devices' traffic on, and
	// Windows sends nothing around the tunnel (KeepInTunnel).
	Shared bool

	// HTTPLogin and SOCKSLogin guard the proxy the user's programs connect to,
	// Hop the one between two engines of one connection.
	HTTPLogin, SOCKSLogin, Hop Login
	// Share is set when a tunnel also serves the other devices of the network.
	Share *Share
	// DirectUDP is the relay that UDP around the VPN goes by (directudp.go); nil
	// where the program runs none, and a socket's later addresses then go the
	// way of its first.
	DirectUDP *DirectUDP
}

// directNames and proxyNames are the names on the "without VPN" and "through
// VPN" lists, for the DNS rules. With the JSON rules on these are the names of
// the rules that match by domain alone, so that a name is looked up the way its
// traffic goes.
func (s *Session) directNames() []string {
	if s.JSON {
		direct, _ := jsonRulesDNSLists(s.JSONRules)
		return direct
	}
	return s.Direct
}

func (s *Session) proxyNames() []string {
	if s.JSON {
		_, proxy := jsonRulesDNSLists(s.JSONRules)
		return proxy
	}
	return s.Proxy
}

// UsedLists are the lists as the routing applies them: none with the JSON
// rules on.
func (s *Session) UsedLists() (block, direct, proxy []string) {
	if s.JSON {
		return nil, nil, nil
	}
	return s.Block, s.Direct, s.Proxy
}

// KeepInTunnel is for a tunnel on a Windows machine that shares its connection.
// There a socket tied to a network card is routed like any other, into the
// tunnel, so whatever sing-box sends around it comes back, round and round. The
// addresses that cannot go through the VPN are left out of the tunnel's routes
// (routedAround); everything else goes through it, the names included.
func (s *Session) KeepInTunnel() {
	s.Shared = true
	s.Mode, s.Countries = "proxy_all", nil
	s.Direct, s.DirectApps = nil, nil
	s.BypassSites, s.FallenSites, s.BypassDNS = nil, nil, ""
	s.LeakProtection = true
	rules := s.JSONRules
	s.JSONRules = nil
	for _, r := range rules {
		if r.Outbound != "direct" {
			s.JSONRules = append(s.JSONRules, r)
		}
	}
}

// routedAround are the addresses kept out of the routes of a shared machine's
// tunnel: the server first dials, and the local network unless it is blocked.
func (s *Session) routedAround(first *link.Node) []string {
	out := hostPrefixes(first.Dials()...)
	if s.AllowLAN {
		out = append(out, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")
	}
	return out
}

// hostPrefixes writes addresses as sing-box takes them; names are left out.
func hostPrefixes(addrs ...string) (out []string) {
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil {
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()).String())
		}
	}
	return out
}
