package enginecfg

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
	// The engines' log levels, in each one's own words.
	XrayLog    string
	SingboxLog string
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
	// DirectDNS, RemoteDNS and BypassDNS are the settings as written.
	DirectDNS, RemoteDNS, BypassDNS string
	StaticHosts                     map[string]string
	// IndependentCache: this sing-box still wants to be told to keep the
	// answers of its servers apart.
	IndependentCache bool
	// XrayResolves gives a proxy session's xray resolvers of its own
	// (xraydns.go); SystemDNS are the system's, for a Direct DNS of "system".
	XrayResolves bool
	SystemDNS    []string

	// TunnelIPv6: the tunnel's interface takes an IPv6 address. HostIPv6: this
	// machine has an IPv6 address of its own to send from.
	TunnelIPv6 bool
	HostIPv6   bool
	MTU        int
	Stack      string

	// HTTPLogin and SOCKSLogin guard the proxy the user's programs connect to,
	// Hop the one between two engines of one connection.
	HTTPLogin, SOCKSLogin, Hop Login
	// Share is set when a tunnel also serves the other devices of the network.
	Share *Share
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
