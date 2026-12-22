package core

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"vair/helper/api"

	"vair/internal/link"
)

// The diagnostics report. One button gathers what a diagnosis needs into a
// zip on the desktop, and the user sends it — nothing is sent from here. It
// began as the testers' report of the 3.0.0 test builds; every build has it
// now (Settings → System → Logs, and the connection bar after a failed
// connect), and a test build still has its own button in the inspector.
//
// It was made a release feature by an issue that took a dozen rounds of
// screenshots: the program on the user's machine that was in the way — another
// VPN client, still running — was one the user did not know they had, and
// every fact about the machine had to be asked for, one command at a time.
// What those rounds asked for is what this collects.
//
// What it holds, and what it leaves out:
//   - report.txt: versions (Vair, helper, engines, the DPI sets), the system,
//     how this copy runs, and what the user wrote about the problem;
//   - vair.txt: what Vair holds now — the connection, the blocks, the last leak
//     check, the engines on disk with their checksums;
//   - system.txt: what on the machine can stand in a tunnel's way — IPv6
//     turned off, the security products, other VPN clients and network
//     filters, running or installed, the firewall rules for Vair's programs,
//     and, from the service, what other programs put into the traffic
//     filtering (WFP's sublayers, providers and callouts; nftables' chains);
//   - network.txt: the adapters (the VPN ones left behind too, with their
//     drivers), the default routes and who owns them, the DNS servers, the
//     system proxy, the DNS policy rules, Windows' and the browsers' own DNS
//     settings (smart multi-homed resolution, encrypted DNS, secure DNS);
//   - checks.txt: when the user leaves the checks on, what the network does
//     at the moment of saving — the system's resolver and how fast, DNS
//     straight to public servers, connections without a name, the check
//     address by each path step by step, the clock (report_checks.go);
//   - events.txt (Windows): the event log's records of the last 30 days that
//     name Vair's programs, service or drivers — crashes, hangs, the service
//     manager's and driver loading's failures, Defender's detections;
//   - settings.json: the settings, with passwords, keys, tokens and login
//     names replaced;
//   - session.json: what the connection runs with — the session panel's rows;
//   - engines/last-*.json: the configs Vair last gave the engines, every key
//     and password hidden (report_configs.go says how);
//   - dpi.json: the DPI bypass's state and the last results of both pickers;
//   - vair.log: the end of Vair's own log, when the user leaves it in — the
//     log file when "Save logs to a file" is on, otherwise this launch's log
//     from memory, which the file says on its first line;
//   - helper.log: with it, the end of the service's log, as the service sends
//     it — without the lines about other accounts (helper diag.go).
// Not collected at all: hardware (MAC) addresses, Wi-Fi network names, the
// computer's name, the list of running programs beyond the known network ones.
// In every file the public IP addresses, the host names of the VPN servers
// (the connected one and those of the open tab) and the names of sites are
// replaced with tokens, the same token for the same value, so the lines can
// still be followed; what follows the host in an address (a subscription's
// token, a private DNS service's account) is hidden; and the user's home
// folder is written as such. The log
// names the address of every connection — a list of the sites visited — so a
// site's name stays only where it is Vair's own (its updates, its checks); the
// picker's test sites are named only in its results (dpi.json), where they are
// what the picker opened, and masked everywhere else, where the same name would
// be a visit.

// TesterReportInput is what the user adds in the report dialog. (The name is
// from the test builds; the generated bindings carry it.)
type TesterReportInput struct {
	Note    string `json:"note"`
	WithLog bool   `json:"with_log"`
	// Checks runs the network checks of checks.txt before saving.
	Checks bool `json:"checks"`
}

// reportLogLines is how much of the end of the log goes in.
const reportLogLines = 5000

// ReportDir is where reports are saved: the desktop.
func ReportDir() string { return reportDirFn() }

// reportDirFn is reportDir; a test points it at a folder of its own.
var reportDirFn = reportDir

// reportServiceFn is reportService; a test leaves the machine's service alone.
var reportServiceFn = reportService

// reportChecksFn is reportChecks; a test sends nothing anywhere.
var reportChecksFn = reportChecks

// TesterReport writes the report and returns where.
func TesterReport(in TesterReportInput) (string, error) {
	dir := reportDirFn()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "vair-report-"+time.Now().Format("20060102-150405")+".zip")
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	zw := zip.NewWriter(f)
	m := newReportMasker()

	var errs []error
	add := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err == nil {
			_, err = w.Write(data)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	addJSON := func(name string, v any, keep ...map[string]bool) {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			return
		}
		add(name, []byte(m.textKeeping(string(b), keep...)))
	}

	// The checks first, side by side with nothing else: what they measure is
	// the network as it is, not as it is while the report reads the machine.
	checks := ""
	if in.Checks {
		checks = reportChecksFn()
	}
	svc, svcWhy := reportServiceFn()
	localWFP, localWhy := reportLocalWFP(svc)

	add("report.txt", []byte(m.text(reportSummary(in))))
	add("vair.txt", []byte(m.text(reportState())))
	add("system.txt", []byte(m.text(reportSystem()+reportFiltering(svc, svcWhy, localWFP, localWhy))))
	add("network.txt", []byte(m.text(reportNetwork())))
	if checks != "" {
		add("checks.txt", []byte(m.text(checks)))
	}
	if ev := reportEvents(); ev != "" {
		add("events.txt", []byte(m.text(ev)))
	}
	addJSON("settings.json", redactedSettings())
	addJSON("session.json", SessionInfo())
	configs := reportConfigs()
	names := make([]string, 0, len(configs))
	for name := range configs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		addJSON("engines/"+name, configs[name])
	}
	addJSON("dpi.json", map[string]any{
		"status":   DPIStatus(),
		"sets":     DPIManifest().Version,
		"pick":     DPIPickStatus(),
		"vpn_pick": DPIVPNPickStatus(),
	}, reportCheckHosts())
	if in.WithLog {
		add("vair.log", []byte(m.text(reportLog())))
		if h := reportHelperLog(svc, svcWhy); h != "" {
			add("helper.log", []byte(m.text(h)))
		}
	}

	if err := zw.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := f.Close(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		os.Remove(path)
		return "", errors.Join(errs...)
	}
	vlog("info", "diagnostics report saved: %s", path)
	return path, nil
}

// reportSummary is report.txt: who, what, where, and the tester's words.
func reportSummary(in TesterReportInput) string {
	var b strings.Builder
	line := func(k, v string) {
		if v == "" {
			v = "—"
		}
		fmt.Fprintf(&b, "%-18s %s\n", k+":", v)
	}
	line("Made", time.Now().Format("2006-01-02 15:04:05 -0700"))
	line("Vair", appVersion)
	line("Build", reportBuild())
	line("System", reportOS()+" ("+runtime.GOOS+"/"+runtime.GOARCH+")")
	line("Helper", reportHelper())
	line("Helper protocol", fmt.Sprint(api.ProtocolVersion))
	line("xray", xrayVersionString())
	line("sing-box", singboxVersionString())
	line("DPI sets", DPIManifest().Version)
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	line("Language", lang)
	if logToFileOn() {
		line("Log file", "on — vair.log is the end of the file, earlier launches included")
	} else {
		line("Log file", "off — vair.log is this launch's log from memory only (Settings → System → «Save logs to a file» keeps it across launches)")
	}
	b.WriteString("\nWhat happened:\n")
	if n := strings.TrimSpace(in.Note); n != "" {
		b.WriteString(n + "\n")
	} else {
		b.WriteString("—\n")
	}
	return b.String()
}

// reportHelper is the helper as this copy sees it.
func reportHelper() string {
	v, _ := lastHelperVersion.Load().(string)
	st := reportHelperState()
	if v != "" {
		return st + ", version " + v
	}
	return st
}

// secretSetting matches the names of settings whose values are credentials —
// as whole words of the name: "socks_pass" is one, "bypass_countries" is not.
var secretSetting = regexp.MustCompile(`(?i)(^|_)(token|pass|password|user|username|secret|key|login|cred|credentials)s?($|_)`)

// shareLink is a configuration's link. It holds the server's credentials (a
// VLESS or VMess id, a password, a WireGuard key) besides its address, and the
// settings keep such links by value — the favourites, the last connection —
// under names secretSetting cannot know. The protocol is kept, the rest goes.
var shareLink = regexp.MustCompile(`(?i)^\s*(vless|vmess|trojan|ssr?|socks[45]?|hysteria2?|hy2|tuic|anytls|wireguard|wg|shadowtls|ssh|vair-json)://`)

// hideLinks replaces every share link in a decoded JSON value, at any depth.
func hideLinks(v any) any {
	switch x := v.(type) {
	case string:
		if m := shareLink.FindStringSubmatch(x); m != nil {
			return strings.ToLower(m[1]) + "://‹config›"
		}
	case []any:
		for i := range x {
			x[i] = hideLinks(x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = hideLinks(x[k])
		}
	}
	return v
}

// redactedSettings is the settings as a map, credentials replaced.
func redactedSettings() map[string]any {
	settingsMu.RLock()
	b, err := json.Marshal(appSettings)
	settingsMu.RUnlock()
	out := map[string]any{}
	if err != nil {
		return out
	}
	_ = json.Unmarshal(b, &out)
	for k, v := range out {
		if !secretSetting.MatchString(k) {
			continue
		}
		switch x := v.(type) {
		case string:
			if x != "" {
				out[k] = "‹hidden›"
			}
		case []any:
			if len(x) > 0 {
				out[k] = "‹hidden›"
			}
		}
	}
	hideLinks(out)
	return out
}

// reportInterfaces lists the adapters by name and state: which are up, which
// is whose (another VPN's adapter is one of the things a report is for), with
// no address at all. Where the system offers no more, this is network.txt.
func reportInterfaces() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return "interfaces: " + err.Error() + "\n"
	}
	var b strings.Builder
	for _, it := range ifs {
		addrs, _ := it.Addrs()
		v4, v6 := 0, 0
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				if p.Addr().Is4() {
					v4++
				} else {
					v6++
				}
			}
		}
		fmt.Fprintf(&b, "%-40s %-28s mtu %-5d IPv4 %d, IPv6 %d\n", it.Name, it.Flags.String(), it.MTU, v4, v6)
	}
	return b.String()
}

// logToFileOn reports whether the log is being written to the file.
func logToFileOn() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.LogToFile
}

// reportLog is the log for the report. With "Save logs to a file" on it is the
// end of the file — earlier launches too — written out first, so the last
// seconds are in it. With it off there is no file to read (or an old one from
// when it was on): the report takes the log this launch holds in memory, the
// Logs panel's, and says so on its first line.
func reportLog() string {
	if logToFileOn() {
		logs.mu.Lock()
		if logs.fw != nil {
			logs.fw.Flush() //nolint:errcheck
		}
		logs.mu.Unlock()
		return tailFile(logFilePath(), reportLogLines)
	}
	var b strings.Builder
	b.WriteString("# \"Save logs to a file\" is off: this is the log of this launch only, from memory (the last lines the Logs panel holds). Earlier launches are not here.\n")
	for _, ln := range logs.snapshot() {
		b.WriteString(time.UnixMilli(ln.T).Format("2006-01-02 15:04:05.000") + " [" + ln.Lvl + "] " + ln.Src + ": " + ln.Msg + "\n")
	}
	return b.String()
}

// tailFile is the last n lines of a file, or a line saying why there are none.
func tailFile(path string, n int) string {
	f, err := os.Open(path)
	if err != nil {
		return "(the log could not be read: " + err.Error() + ")\n"
	}
	defer f.Close()
	ring := make([]string, 0, n)
	sc := bufio.NewScanner(io.LimitReader(f, 256<<20))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if len(ring) == n {
			ring = ring[1:]
		}
		ring = append(ring, sc.Text())
	}
	return strings.Join(ring, "\n") + "\n"
}

// ── masking ──────────────────────────────────────────────────────────────────

// reportMasker replaces public addresses, the VPN servers' host names and the
// names of sites with tokens, the same token for the same value.
type reportMasker struct {
	tokens map[string]string
	n4, n6 int
	nULA   int
	nLL    int
	nSite  int
	hosts  *strings.Replacer
	keep   map[string]bool // site names left as they are (reportKeptHosts)
	home   []string        // the home folder, as paths may write it
}

var (
	reIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reIPv6 = regexp.MustCompile(`(?i)\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b`)
	// reHost is a host name: dot-separated labels, all lower case — the log and
	// the settings write them so, and Go's identifiers (core.Foo) are not — the
	// last one letters only, so versions (1.0.6, 2026.11.22-dev18) are not one.
	reHost = regexp.MustCompile(`\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
	// reUserDir is another account's home folder — C:\Users\Name (as a path,
	// escaped in JSON, or with forward slashes) and /home/name. The user's own
	// is written %USERPROFILE% before this runs; another account's name is
	// replaced, since a program of theirs can turn up in the lists.
	reUserDir = regexp.MustCompile(`(?i)(\b[a-z]:(?:\\\\|\\|/)users(?:\\\\|\\|/)|/home/)([^\\/\r\n\t"':*?<>|,]+)`)
)

// reURL is an address with a path or a query: what follows the host is where
// a subscription's token, a private DNS service's account or a remote panel's
// key is written.
var reURL = regexp.MustCompile(`(?i)\b((?:https?|wss?|tls|quic|h3)://)([^\s/?#"'<>\\]+)([/?#][^\s"'<>\\]*)`)

// reportPlainPaths are paths that are the same for everyone.
var reportPlainPaths = map[string]bool{
	"/": true, "/dns-query": true, "/generate_204": true, "/gen_204": true, "/cdn-cgi/trace": true,
}

// urlPaths hides what follows the host of an address, unless the host is one
// of Vair's own (and not this machine: a local panel's address carries its
// key) or the path is one of reportPlainPaths.
func (m *reportMasker) urlPaths(s string, extra ...map[string]bool) string {
	return reURL.ReplaceAllStringFunc(s, func(x string) string {
		sm := reURL.FindStringSubmatch(x)
		scheme, host, rest := sm[1], sm[2], sm[3]
		name := strings.ToLower(host)
		if h, _, err := net.SplitHostPort(name); err == nil {
			name = h
		}
		name = strings.Trim(name, "[]")
		local := name == "localhost"
		if a, err := netip.ParseAddr(name); err == nil && a.IsLoopback() {
			local = true
		}
		kept := m.keep[name]
		for _, e := range extra {
			kept = kept || e[name]
		}
		if (kept && !local) || reportPlainPaths[rest] {
			return x
		}
		return scheme + host + "/‹path›"
	})
}

// reportSharedDirs are the folders under C:\Users that belong to no one.
var reportSharedDirs = map[string]bool{"public": true, "default": true, "default user": true, "all users": true}

// reportFileExt are endings that make a name a file, not a host.
var reportFileExt = map[string]bool{
	"log": true, "json": true, "exe": true, "dll": true, "sys": true, "lua": true, "txt": true, "bin": true,
	"js": true, "ts": true, "tsx": true, "go": true, "zip": true, "gz": true, "tar": true, "sig": true, "yml": true,
	"yaml": true, "toml": true, "ini": true, "cfg": true, "conf": true, "md": true, "html": true, "css": true,
	"png": true, "ico": true, "svg": true, "db": true, "tmp": true, "bak": true, "old": true, "dat": true,
	"pem": true, "crt": true, "key": true, "ps1": true, "cmd": true, "bat": true, "sh": true, "srs": true,
	"lnk": true, "msi": true, "deb": true, "rpm": true, "pid": true, "sock": true, "filter": true,
}

// reportOwnHosts are the names Vair itself talks to — its updates, the checks
// that a connection carries traffic, the speed test, the address lookup, the
// DNS-over-HTTPS servers it offers. They say nothing about the person, and a
// diagnosis reads them.
var reportOwnHosts = []string{
	"raw.githubusercontent.com", "objects.githubusercontent.com", "github.com", "api.github.com", "raw.githack.com",
	"www.gstatic.com", "speed.cloudflare.com", "cachefly.cachefly.net",
	"ipwho.is", "ip-api.com", "ifconfig.me", "ipv6.icanhazip.com", "icanhazip.com", "api.ipify.org",
	"dns.quad9.net", "cloudflare-dns.com", "dns.google", "dns.adguard-dns.com",
	"localhost",
}

// reportKeptHosts: Vair's own names, left as they are in every file.
func reportKeptHosts() map[string]bool {
	keep := map[string]bool{}
	for _, h := range reportOwnHosts {
		keep[h] = true
	}
	return keep
}

// reportCheckHosts: the hosts of the picker's test sites — the bundle's public
// check addresses, which the picker opens itself. Left as they are in the
// picker's results only.
func reportCheckHosts() map[string]bool {
	keep := map[string]bool{}
	for _, s := range DPIManifest().Services {
		for _, u := range s.Check {
			if h := urlHost(u); h != "" {
				keep[h] = true
			}
		}
	}
	return keep
}

// urlHost is the host of an https address, "" if it has none.
func urlHost(u string) string {
	rest, ok := strings.CutPrefix(strings.ToLower(u), "https://")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "/:?#"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

func newReportMasker() *reportMasker {
	m := &reportMasker{tokens: map[string]string{}, keep: reportKeptHosts()}
	if h, err := os.UserHomeDir(); err == nil && len(h) > 3 {
		m.home = []string{h, filepath.ToSlash(h), strings.ReplaceAll(h, `\`, `\\`)}
	}
	hosts := reportServerHosts()
	sort.Slice(hosts, func(i, j int) bool { return len(hosts[i]) > len(hosts[j]) })
	var pairs []string
	for i, h := range hosts {
		pairs = append(pairs, h, fmt.Sprintf("‹server-%d›", i+1))
	}
	m.hosts = strings.NewReplacer(pairs...)
	return m
}

// text masks one text.
func (m *reportMasker) text(s string) string { return m.textKeeping(s) }

// textKeeping masks one text, leaving the names in extra as well.
func (m *reportMasker) textKeeping(s string, extra ...map[string]bool) string {
	s = m.urlPaths(s, extra...)
	for _, h := range m.home {
		s = replaceFold(s, h, "%USERPROFILE%")
	}
	s = reUserDir.ReplaceAllStringFunc(s, func(x string) string {
		sm := reUserDir.FindStringSubmatch(x)
		if len(sm) < 3 || reportSharedDirs[strings.ToLower(sm[2])] {
			return x
		}
		return sm[1] + "‹user›"
	})
	s = m.hosts.Replace(s)
	s = reHost.ReplaceAllStringFunc(s, func(x string) string {
		last := x[strings.LastIndexByte(x, '.')+1:]
		if reportFileExt[last] || m.keep[x] {
			return x
		}
		for _, k := range extra {
			if k[x] {
				return x
			}
		}
		if t, ok := m.tokens[x]; ok {
			return t
		}
		m.nSite++
		t := fmt.Sprintf("‹site-%d›", m.nSite)
		m.tokens[x] = t
		return t
	})
	s = reIPv4.ReplaceAllStringFunc(s, func(x string) string {
		a, err := netip.ParseAddr(x)
		if err != nil || !reportPublic(a) || reportKnownResolver(a) {
			return x
		}
		if t, ok := m.tokens[x]; ok {
			return t
		}
		m.n4++
		t := fmt.Sprintf("‹ip-%d›", m.n4)
		m.tokens[x] = t
		return t
	})
	return reIPv6.ReplaceAllStringFunc(s, func(x string) string {
		a, err := netip.ParseAddr(x)
		if err != nil || !a.Is6() || a.Is4In6() || reportKnownResolver(a) {
			return x
		}
		var t string
		switch {
		case reportPublic(a):
			if t = m.tokens[x]; t == "" {
				m.n6++
				t = fmt.Sprintf("‹ip6-%d›", m.n6)
			}
		case reportPrivateID(a):
			// A home network's unique-local prefix is drawn at random and kept
			// for good, and a link-local address can carry the adapter's
			// hardware address: either names the network or the machine as
			// well as a MAC address would, which the report leaves out.
			if t = m.tokens[x]; t == "" {
				if a.IsLinkLocalUnicast() {
					m.nLL++
					t = fmt.Sprintf("‹ll6-%d›", m.nLL)
				} else {
					m.nULA++
					t = fmt.Sprintf("‹ula-%d›", m.nULA)
				}
			}
		default:
			return x
		}
		m.tokens[x] = t
		return t
	})
}

// replaceFold replaces every occurrence of old in s, ignoring case — Windows
// writes the same folder as C:\Users\Name and c:\users\name.
func replaceFold(s, old, new string) string {
	if old == "" {
		return s
	}
	lo, lold := strings.ToLower(s), strings.ToLower(old)
	if len(lo) != len(s) {
		return strings.ReplaceAll(s, old, new) // a case change altered the length: exact only
	}
	var b strings.Builder
	i := 0
	for {
		j := strings.Index(lo[i:], lold)
		if j < 0 {
			b.WriteString(s[i:])
			return b.String()
		}
		b.WriteString(s[i : i+j])
		b.WriteString(new)
		i += j + len(old)
	}
}

// reportPublic is an address that says where someone is: not loopback, not a
// private or link-local one, not the tunnel's own or the fake-address range,
// not a documentation one.
func reportPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range []string{"100.64.0.0/10", "198.18.0.0/15", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return false
		}
	}
	return true
}

// reportWellKnownULA are unique-local ranges that belong to software, not to
// anyone's network: Vair's tunnel and Tailscale's.
var reportWellKnownULA = []netip.Prefix{
	netip.MustParsePrefix("fdfe:dcba:9876::/48"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

// reportPrivateID is an IPv6 address that identifies a network or a machine
// without being public: a unique-local one outside reportWellKnownULA, or a
// link-local one other than the bare fe80::1 routers often use.
func reportPrivateID(a netip.Addr) bool {
	a = a.Unmap()
	if !a.Is6() {
		return false
	}
	if a.IsLinkLocalUnicast() {
		return a != netip.MustParseAddr("fe80::1")
	}
	if !netip.MustParsePrefix("fc00::/7").Contains(a) {
		return false
	}
	for _, p := range reportWellKnownULA {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// reportResolvers are the public DNS services everyone may use. An adapter set
// to one of them says which service, not where the person is — and whether the
// system asks a public resolver or the provider's is one of the things a
// diagnosis of DNS trouble reads first. Any other public address, the
// provider's resolver included, stays masked.
var reportResolvers = func() map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, s := range []string{
		"1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", // Cloudflare
		"2606:4700:4700::1111", "2606:4700:4700::1001",
		"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844", // Google
		"9.9.9.9", "149.112.112.112", "9.9.9.11", "149.112.112.11", "2620:fe::fe", "2620:fe::9", // Quad9
		"94.140.14.14", "94.140.15.15", "94.140.14.15", "94.140.15.16", // AdGuard
		"2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
		"77.88.8.8", "77.88.8.1", "77.88.8.88", "77.88.8.2", "77.88.8.7", "77.88.8.3", // Yandex
		"2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff",
		"208.67.222.222", "208.67.220.220", // OpenDNS
		"76.76.2.0", "76.76.10.0", // Control D
		"185.228.168.9", "185.228.169.9", // CleanBrowsing
	} {
		m[netip.MustParseAddr(s)] = true
	}
	return m
}()

// reportKnownResolver reports whether a is one of reportResolvers.
func reportKnownResolver(a netip.Addr) bool { return reportResolvers[a.Unmap()] }

// reportServerHosts are the host names of the VPN servers a report could name:
// the connected one and those of the open tab. Addresses are left to the
// address masking.
func reportServerHosts() []string {
	seen := map[string]bool{}
	var out []string
	note := func(raw string) {
		n, err := link.ParseNode(raw)
		if err != nil || n == nil {
			return
		}
		h := strings.ToLower(strings.TrimSpace(n.Host))
		if h == "" || seen[h] || !strings.Contains(h, ".") {
			return
		}
		if _, err := netip.ParseAddr(h); err == nil {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	if cs := state.conn.snap(); cs.ConnRaw != "" {
		note(cs.ConnRaw)
	}
	entries := loadTestEntries(activeTabID(), nil)
	if len(entries) > 2000 {
		entries = entries[:2000]
	}
	for _, e := range entries {
		e.mu.Lock()
		raw := e.Raw
		e.mu.Unlock()
		note(raw)
	}
	return out
}
