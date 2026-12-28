package core

import (
	"math/rand/v2"
	"net"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"

	"vair/internal/dpi"
	"vair/internal/link"

	"vair/internal/enginecfg"
)

// What the engines' configurations are built from: the settings as they were at
// one moment, with every "unset", "switched off" and "not usable" already
// answered, and what the machine and the running program say for themselves. A
// builder reads nothing else (enginecfg.Session).
//
// The methods on *AppSettings below take no lock and write no log: they are
// for a copy, or for a caller that holds settingsMu.

// settingsNow is a copy of the settings. Its lists are shared with the live
// ones and must not be written; the program replaces them whole.
func settingsNow() AppSettings {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings
}

// dialOptions is how a server is dialled now, for a test's configuration.
func dialOptions() *enginecfg.Options {
	s := settingsNow()
	return s.dialOptions()
}

func (s *AppSettings) dialOptions() *enginecfg.Options {
	return &enginecfg.Options{
		Fingerprint: s.fingerprint(),
		Mux:         s.mux(),
		IPv6:        s.ipv6(),
		RemoteDNS:   s.remoteDNS(),
		XrayLog:     s.xrayLogLevel(),
		SingboxLog:  s.singboxLogLevel(),
		ServerLog:   s.serverLogLevel(),
	}
}

// proxySession and tunSession take the snapshot a connection is built from.
// engine is the one that does the routing: sing-box in every tunnel. The lists
// of the routing mode are brought up to date first, and the rule counters are
// told which rules the engine is about to get, so that "never matched" can be
// told apart from "edited since this connection started, not loaded yet".
func proxySession(engine string) *enginecfg.Session { return newSession(engine, false) }
func tunSession() *enginecfg.Session                { return newSession("singbox", true) }

// lastFakeIPPart numbers the tunnels for FakeIPPart. In memory alone; it begins
// anywhere, so that a program started again is not likely to begin with the part
// it had ended with.
var lastFakeIPPart atomic.Uint32

func init() { lastFakeIPPart.Store(rand.Uint32()) }

func newSession(engine string, tun bool) *enginecfg.Session {
	set := settingsNow()
	urls := set.blocklistURLs()
	mode, countries := set.routingMode(), set.bypassCountries()
	refreshRoutingLists(engine, mode, countries, urls)

	s := &enginecfg.Session{
		BypassSites:      dpi.RoutedSites(),
		FallenSites:      dpi.FallenSites(),
		RuleSetDir:       ruleSetRoot(),
		IndependentCache: dnsIndependentCache(),
		HostIPv6:         hostHasGlobalIPv6(),
		AutoRedirect:     runtime.GOOS == "linux", // adaptTUNConfig turns it on
		Hop:              enginecfg.Login{User: proxyAuthUser, Pass: proxyAuthPass},
	}
	set.decide(s, tun)
	xray, singbox := engineBins()
	s.Engines = []string{xray, singbox}
	s.SystemDNS = systemDNSAddrs()

	if tun {
		s.SearchDomains = searchDomains()
		s.FakeIPPart = lastFakeIPPart.Add(1)
		s.TunnelIPv6 = tunTakesIPv6(s.IPv6)
		if forwards, _ := uplinkForwards(); forwards {
			s.KeepInTunnel()
		}
	}

	block, direct, proxy := s.UsedLists()
	if engine == "xray" {
		armRuleStatsProxy(block, direct, proxy)
	} else {
		armRuleStats(block, direct, proxy, s.DirectApps)
	}
	return s
}

// decide writes into s what the settings alone decide, the rest of it being the
// machine's and the program's. outdated asks it again for a connection that is up.
func (set *AppSettings) decide(s *enginecfg.Session, tun bool) {
	s.Options = *set.dialOptions()
	s.Mode, s.Countries = set.routingMode(), set.bypassCountries()
	s.Order, s.JSON = set.RuleOrder, set.RulesJSONEnabled
	s.AllowLAN = !set.BlockLAN
	s.CheckURL, s.CheckIPHost = checkURLOr(set.TunnelCheckURL), set.checkIPHost()
	s.LeakProtection, s.FakeIP = set.DNSLeakProtection, set.fakeIP()
	s.DirectDNS, s.BypassDNS = set.directDNS(), strings.TrimSpace(set.DPIDNS)
	s.StaticHosts = staticHostsOf(set)
	s.MTU, s.Stack = effectiveMTU(set.TUNMTU, set.ipv6()), set.tunStack()
	s.HTTPLogin, s.SOCKSLogin = set.httpLogin(), set.socksLogin()

	s.Block, s.Direct, s.Proxy, s.DirectApps = nil, nil, nil, nil
	if !set.BlockDomainsDisabled {
		s.Block = trimList(set.BlockDomains)
	}
	if !set.DirectDomainsDisabled {
		s.Direct = trimList(set.DirectDomains)
	}
	if !set.ProxyDomainsDisabled {
		s.Proxy = trimList(set.ProxyDomains)
	}
	if !set.DirectAppsDisabled {
		s.DirectApps = append([]string(nil), set.DirectApps...)
	}
	s.JSONRules = nil
	if s.JSON {
		s.JSONRules = readJSONRules(set.RulesJSON)
	}
	s.ListFiles = nil
	for _, u := range set.blocklistURLs() {
		s.ListFiles = append(s.ListFiles, customBlocklistPathFor(u))
	}

	s.EngineResolves, s.Share = false, nil
	if !tun {
		s.EngineResolves = proxyBlockStopsSystemDNS && set.ProxyKillSwitch
	} else if set.TunShareProxy {
		s.Share = &enginecfg.Share{Bind: set.proxyBind()}
		s.Share.HTTPPort, s.Share.SOCKSPort, _ = set.proxyPorts()
	}
}

// readJSONRules reads the JSON rules and says in the log what is left out.
func readJSONRules(text string) []enginecfg.JSONRule {
	rules, warnings, err := enginecfg.ParseRulesJSON(text)
	if err != nil {
		builderLog("warning", "routing: the JSON rules are not applied — %v", err)
		return nil
	}
	for _, w := range warnings {
		builderLog("warning", "routing: JSON %s", w)
	}
	return rules
}

// hybridTUNConfig is the tunnel's configuration as this platform runs it: the
// platform gets to rewrite what it must (no-op on Windows; on Linux the interface
// name, auto_redirect and what the privileged helper accepts). Doing it here
// rather than threading conditionals through the builder keeps one shape to read.
func hybridTUNConfig(s *enginecfg.Session, nodes []*link.Node, iface string, socksPort int) map[string]interface{} {
	cfg := s.HybridTUN(nodes, iface, socksPort)
	if cfg != nil {
		adaptTUNConfig(cfg)
	}
	return cfg
}

// ─────────────── the settings, as the engines get them ───────────────

// validTLSFingerprints are the uTLS fingerprints xray accepts. Kept as a set so
// a stale/garbage setting can't be injected into the generated config.
var validTLSFingerprints = map[string]bool{
	"chrome": true, "firefox": true, "safari": true, "ios": true, "android": true,
	"edge": true, "360": true, "qq": true, "random": true, "randomized": true,
}

// fingerprint is the configured uTLS fingerprint, "chrome" when unset or
// invalid.
func (s *AppSettings) fingerprint() string {
	fp := strings.TrimSpace(s.TLSFingerprint)
	if !validTLSFingerprints[fp] {
		return "chrome"
	}
	return fp
}

// mux is how many connections share one to the server, 0 with Mux off.
func (s *AppSettings) mux() int {
	switch n := s.MuxConcurrency; {
	case !s.MuxEnabled:
		return 0
	case n <= 0:
		return enginecfg.DefaultMuxConcurrency
	case n > enginecfg.MaxMuxConcurrency:
		return enginecfg.MaxMuxConcurrency
	default:
		return n
	}
}

func (s *AppSettings) ipv6() string {
	switch s.IPv6Mode {
	case enginecfg.IPv6Tunnel, enginecfg.IPv6Direct:
		return s.IPv6Mode
	}
	return enginecfg.IPv6Blocked
}

// xrayLogLevel, singboxLogLevel and serverLogLevel (a sing-box behind a tunnel)
// are the log verbosity for generated configs.
// Default is quiet (warning/warn); the "Verbose logs" setting bumps both to
// info so the Logs panel shows per-connection detail.
//
// We deliberately KEEP xray's access log on in quiet (non-verbose) mode: its
// one-line-per-connection entries ("accepted host:port [in -> out]") are a
// useful summary of what's routed where (proxy vs direct), without the
// info-level transport spam. quiet = warnings/errors + access; verbose
// (loglevel "info") adds the per-connection internals ("creating connection",
// "taking detour", "sniffed domain", …). The rate-limit gate keeps even a busy
// TUN session bounded, and the server-IP route carve-out prevents the old
// connection-storm flood.
func (s *AppSettings) xrayLogLevel() string {
	if s.VerboseLogs {
		return "info"
	}
	return "warning"
}

func (s *AppSettings) serverLogLevel() string {
	if s.VerboseLogs {
		return "info"
	}
	return "warn"
}

func (s *AppSettings) singboxLogLevel() string {
	// Rule statistics need debug: "router: match[3] domain_suffix=… => route(…)"
	// is the only line where sing-box names the rule it matched, and it is not
	// printed at info.
	if s.RuleStats {
		return "debug"
	}
	return s.serverLogLevel()
}

// tunStack is the TCP/IP stack for the tunnel inbound, defaulting to the one
// every platform behaves the same on. Anything unrecognised (an old file, a
// hand-edited settings.json) falls back to that default rather than handing the
// engine a word it will refuse to start on.
func (s *AppSettings) tunStack() string {
	switch s.TUNStack {
	case "system", "mixed":
		return s.TUNStack
	}
	return "gvisor"
}

// fakeIP: placeholders are meaningful only with leak protection on, which is
// what sends the tunnelled names to the module that hands them out.
func (s *AppSettings) fakeIP() bool { return s.DNSLeakProtection && !s.FakeIPDisabled }

func (s *AppSettings) directDNS() string {
	if v := strings.TrimSpace(s.DirectDNS); v != "" {
		return v
	}
	return enginecfg.DefaultDirectDNS
}

func (s *AppSettings) remoteDNS() string {
	if v := strings.TrimSpace(s.RemoteDNS); v != "" {
		return v
	}
	return enginecfg.DefaultRemoteDNS
}

// staticHosts is the user-defined hosts map with the lines that are not an
// address left out, and those lines. Nil when none are set.
func (s *AppSettings) staticHosts() (hosts map[string]string, bad []string) {
	if len(s.StaticHosts) == 0 {
		return nil, nil
	}
	hosts = make(map[string]string, len(s.StaticHosts))
	for k, v := range s.StaticHosts {
		k = strings.TrimSpace(strings.ToLower(k))
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			continue
		}
		// An address that is not one is left out. It used to go into the
		// engine's DNS module as it was, and one such line stopped every TUN
		// connection with an error about dns.servers[5].predefined.
		if net.ParseIP(v) == nil {
			bad = append(bad, k+" "+v)
			continue
		}
		hosts[k] = v
	}
	sort.Strings(bad)
	return hosts, bad
}

// staticHostsOf is staticHosts with the lines left out named in the log.
func staticHostsOf(s *AppSettings) map[string]string {
	hosts, bad := s.staticHosts()
	if len(bad) > 0 {
		warnBadStaticHosts(strings.Join(bad, ", "))
	}
	return hosts
}

// socksLogin is the login the user-facing SOCKS5 listener should require. Empty
// when SOCKS auth is off — the listener then accepts connections without
// credentials. When on, it is the user's own, with the per-launch random ones
// in place of a field left blank.
func (s *AppSettings) socksLogin() enginecfg.Login {
	return loginOf(s.SocksAuth, s.SocksUser, s.SocksPass)
}

// httpLogin is the same for the user-facing HTTP listener. It applies to both
// the proxy-mode listener and the TUN "share proxy over LAN" one.
func (s *AppSettings) httpLogin() enginecfg.Login {
	return loginOf(s.HttpAuth, s.HttpUser, s.HttpPass)
}

func loginOf(on bool, user, pass string) enginecfg.Login {
	if !on {
		return enginecfg.Login{}
	}
	return enginecfg.Login{
		User: link.FirstNonEmpty(strings.TrimSpace(user), proxyAuthUser),
		Pass: link.FirstNonEmpty(strings.TrimSpace(pass), proxyAuthPass),
	}
}
