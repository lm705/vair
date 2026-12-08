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
)

// The testers' report (3.0.0 test builds). One button gathers what a
// diagnosis of the build needs into a zip on the desktop, and the tester sends
// it — nothing is sent from here. Only a build made with the "testers" tag has
// the button (testerBuild); a release build answers that it makes no reports.
//
// What it holds, and what it leaves out:
//   - report.txt: versions (Vair, helper, engines, the DPI sets), the system,
//     how this copy runs, and what the tester wrote about the problem;
//   - settings.json: the settings, with passwords, keys, tokens and login
//     names replaced;
//   - session.json: what the connection runs with — the session panel's rows;
//   - dpi.json: the DPI bypass's state and the last results of both pickers;
//   - network.txt: the network adapters by name and state, no addresses;
//   - vair.log: the end of Vair's own log, when the tester leaves it in — the
//     log file when "Save logs to a file" is on, otherwise this launch's log
//     from memory, which the file says on its first line.
// In every file the public IP addresses, the host names of the VPN servers
// (the connected one and those of the open tab) and the names of sites are
// replaced with tokens, the same token for the same value, so the lines can
// still be followed; and the user's home folder is written as such. The log
// names the address of every connection — a list of the sites visited — so a
// site's name stays only where it is Vair's own (its updates, its checks); the
// picker's test sites are named only in its results (dpi.json), where they are
// what the picker opened, and masked everywhere else, where the same name would
// be a visit.

// TesterReportInput is what the tester adds in the report dialog.
type TesterReportInput struct {
	Note     string `json:"note"`
	Provider string `json:"provider"`
	City     string `json:"city"`
	WithLog  bool   `json:"with_log"`
}

// reportLogLines is how much of the end of the log goes in.
const reportLogLines = 5000

// ReportDir is where reports are saved: the desktop.
func ReportDir() string { return reportDir() }

// TesterReport writes the report and returns where.
func TesterReport(in TesterReportInput) (string, error) {
	if !testerBuild {
		return "", errors.New("this build makes no tester reports")
	}
	dir := reportDir()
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

	add("report.txt", []byte(m.text(reportSummary(in))))
	addJSON("settings.json", redactedSettings())
	addJSON("session.json", SessionInfo())
	addJSON("dpi.json", map[string]any{
		"status":   DPIStatus(),
		"sets":     DPIManifest().Version,
		"pick":     DPIPickStatus(),
		"vpn_pick": DPIVPNPickStatus(),
	}, reportCheckHosts())
	add("network.txt", []byte(reportNetwork()))
	if in.WithLog {
		add("vair.log", []byte(m.text(reportLog())))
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
	vlog("info", "tester report saved: %s", path)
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
	line("Provider", strings.TrimSpace(in.Provider))
	line("City", strings.TrimSpace(in.City))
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
	return out
}

// reportNetwork lists the adapters by name and state: which are up, which is
// whose (another VPN's adapter is one of the things a report is for), with no
// address at all.
func reportNetwork() string {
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
)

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
	for _, h := range m.home {
		s = replaceFold(s, h, "%USERPROFILE%")
	}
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
		if err != nil || !reportPublic(a) {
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
		if err != nil || !a.Is6() || !reportPublic(a) {
			return x
		}
		if t, ok := m.tokens[x]; ok {
			return t
		}
		m.n6++
		t := fmt.Sprintf("‹ip6-%d›", m.n6)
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

// reportServerHosts are the host names of the VPN servers a report could name:
// the connected one and those of the open tab. Addresses are left to the
// address masking.
func reportServerHosts() []string {
	seen := map[string]bool{}
	var out []string
	note := func(raw string) {
		n, err := parseNode(raw)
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
