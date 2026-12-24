package report

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// What is taken out of every file of the report, and what stays.

// reportMasker replaces public addresses, the VPN servers' host names, the names
// of sites, links and credentials with tokens, the same token for the same value.
type reportMasker struct {
	tokens       map[string]string
	count        map[string]int
	servers      []string // the VPN servers' host names, longest first
	serverTokens map[string]string
	keep         map[string]bool // site names left as they are (reportKeptHosts)
	home         []string        // the home folder, as paths may write it
}

// token is what stands for a value of one kind.
func (m *reportMasker) token(kind, value string) string {
	key := kind + " " + value
	t := m.tokens[key]
	if t == "" {
		m.count[kind]++
		t = fmt.Sprintf("‹%s-%d›", kind, m.count[kind])
		m.tokens[key] = t
	}
	return t
}

var (
	// reUserDir is another account's home folder — C:\Users\Name (as a path,
	// escaped in JSON, or with forward slashes) and /home/name. The user's own
	// is written %USERPROFILE% before this runs; another account's name is
	// replaced, since a program of theirs can turn up in the lists.
	reUserDir = regexp.MustCompile(`(?i)(\b[a-z]:(?:\\\\|\\|/)users(?:\\\\|\\|/)|/home/)([^\\/\r\n\t"':*?<>|,]+)`)
)

// reURL is an address with a path or a query: what follows the host is where
// a subscription's token, a private DNS service's account or a remote panel's
// key is written.
var reURL = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)([^\s/?#"'<>\\]+)([/?#]` + inURL + `*)`)

var (
	// reLink is a configuration's link anywhere in a text (see shareLink).
	reLink = regexp.MustCompile(`(?i)\b(vless|vmess|trojan|ssr?|socks[45]?h?|hysteria2?|hy2|tuic|anytls|wireguard|wg|shadowtls|ssh|vair-json)://(` + inURL + `+)`)
	// reURLUser is a login in an address, reUser one before a host alone.
	reURLUser = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)(?:[^\s/?#"'<>\\]|\\u00[0-9a-f]{2})+@`)
	reUser    = regexp.MustCompile(`[\p{L}\p{N}._%+:-]+@((?:[\p{L}\p{N}_-]+\.)+[\p{L}\p{N}_-]+|\[)`)
	// reRule is a routing rule that names sites without writing a host.
	reRule      = regexp.MustCompile(`(?i)\b(regexp|keyword):(?:[^\s"\\]|\\\\|\\[^"\\])*`)
	reRuleInLog = regexp.MustCompile(`\b(domain_(?:keyword|regex))=(?:\[[^\]]*\]|\S+)`)
	// reZone is the offset of the time zone, in sing-box's log and in JSON.
	reZoneBefore = regexp.MustCompile(`[+-]\d{4} (\d{4}-\d{2}-\d{2} \d{2}:)`)
	reZoneAfter  = regexp.MustCompile(`(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?) ?[+-]\d{2}:?\d{2}\b`)
	reVersionAt  = regexp.MustCompile(`@v\d|\.service$`)
)

// secrets hides links, logins, the rules that name sites by a part of them, and
// the time zone.
func (m *reportMasker) secrets(s string) string {
	s = reLink.ReplaceAllStringFunc(s, func(x string) string {
		sm := reLink.FindStringSubmatch(x)
		scheme := strings.ToLower(sm[1])
		if (strings.HasPrefix(scheme, "socks") || scheme == "ssh") && !strings.ContainsAny(sm[2], "@?#/") {
			return x // a proxy's address, with nothing of a login in it
		}
		return scheme + "://‹config›"
	})
	s = reURLUser.ReplaceAllString(s, "$1‹hidden›@")
	s = reUser.ReplaceAllStringFunc(s, func(x string) string {
		if reVersionAt.MatchString(x) {
			return x
		}
		return "‹hidden›" + x[strings.LastIndexByte(x, '@'):]
	})
	s = reRule.ReplaceAllString(s, "$1:‹hidden›")
	s = reRuleInLog.ReplaceAllString(s, "$1=‹hidden›")
	s = reZoneBefore.ReplaceAllString(s, "$1")
	return reZoneAfter.ReplaceAllString(s, "$1")
}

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
	"service": true, "socket": true, "target": true, "slice": true, "scope": true, "desktop": true,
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
func reportCheckHosts(urls []string) map[string]bool {
	keep := map[string]bool{}
	for _, u := range urls {
		if h := urlHost(u); h != "" {
			keep[h] = true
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

// newReportMasker makes one that knows the VPN servers by their host names.
func newReportMasker(servers []string) *reportMasker {
	m := &reportMasker{tokens: map[string]string{}, count: map[string]int{}, serverTokens: map[string]string{}, keep: reportKeptHosts()}
	if h, err := os.UserHomeDir(); err == nil && len(h) > 3 {
		m.home = []string{h, filepath.ToSlash(h), strings.ReplaceAll(h, `\`, `\\`)}
	}
	for _, h := range servers {
		h = strings.ToLower(h)
		if h != "" && m.serverTokens[h] == "" {
			m.serverTokens[h] = "?"
			m.servers = append(m.servers, h)
		}
	}
	sort.SliceStable(m.servers, func(i, j int) bool { return len(m.servers[i]) > len(m.servers[j]) })
	for i, h := range m.servers {
		m.serverTokens[h] = fmt.Sprintf("‹server-%d›", i+1)
	}
	return m
}

// text masks one text.
func (m *reportMasker) text(s string) string { return m.textKeeping(s) }

// textKeeping masks one text, leaving the names in extra as well.
func (m *reportMasker) textKeeping(s string, extra ...map[string]bool) string {
	s = m.urlPaths(m.secrets(s), extra...)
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
	return m.addresses6(m.addresses4(m.names(s, extra...)))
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
func redactedSettings(settings any) map[string]any {
	b, err := json.Marshal(settings)
	out := map[string]any{}
	if err != nil {
		return out
	}
	_ = json.Unmarshal(b, &out)
	for k, v := range out {
		if siteList.MatchString(k) {
			out[k] = hideWords(k, v)
			continue
		}
		if !secretSetting.MatchString(k) && k != "bg_image" { // a picture's name is the user's own words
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
