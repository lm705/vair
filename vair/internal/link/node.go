package link

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Logf receives the few lines the parsing has to say (a subscription's entries
// that were skipped, a value filled in for the user). Set once, at start, by the
// program; nothing is written until then.
var Logf = func(level, format string, args ...interface{}) {}

// NodeKind identifies the proxy protocol of a single node. The kind drives
// engine selection (xray for TCP-family, sing-box for UDP-family) and the
// per-protocol parser / outbound builder dispatch.
type NodeKind string

const (
	KindVLESS     NodeKind = "vless"
	KindVMess     NodeKind = "vmess"
	KindTrojan    NodeKind = "trojan"
	KindSS        NodeKind = "ss" // includes SS2022 (distinguished by method)
	KindHysteria2 NodeKind = "hysteria2"
	KindHysteria  NodeKind = "hysteria" // v1
	KindTUIC      NodeKind = "tuic"
	KindAnyTLS    NodeKind = "anytls"
	KindWireGuard NodeKind = "wireguard"
	KindSOCKS     NodeKind = "socks"
	KindHTTP      NodeKind = "http"
)

// Node is the engine-agnostic descriptor of a parsed proxy URL. Exactly one
// of the per-protocol pointers is non-nil; that pointer holds the protocol
// specific parameters. Common fields (Host/Port/Name/Network/Security) are
// lifted up for the UI table and routing logic.
type Node struct {
	Kind     NodeKind
	Raw      string
	Name     string
	Host     string
	Port     int
	Network  string // UI display: tcp/ws/grpc/quic/...
	Security string // UI display: none/tls/reality/<ss method>

	Vless     *VlessParams
	Trojan    *TrojanParams
	Vmess     *VmessParams
	SS        *SSParams
	Hysteria2 *Hysteria2Params
	Hysteria  *HysteriaParams // v1
	TUIC      *TuicParams
	AnyTLS    *AnyTLSParams
	WireGuard *WireGuardParams
	Proxy     *ProxyParams
	JSON      *JSONParams // a raw outbound — see jsonconfig.go
}

// NodeSchemes lists the URL schemes Vair recognises as proxy node URLs. The
// list is consulted by the fetch / parse path to decide whether a line is a
// candidate node. Order doesn't matter for prefix matching, but for the
// "earliest match in a line" scan it doesn't either — we pick whichever
// scheme appears earliest.
var NodeSchemes = []string{
	jsonScheme,
	"vless://",
	"vmess://",
	"trojan://",
	"ss://",
	"hysteria2://",
	"hy2://",
	"hysteria://",
	"tuic://",
	"anytls://",
	"wireguard://",
	"wg://",
	// A plain proxy. socks5:// before socks:// only for tidiness — the scan
	// skips past whichever it matched, so either order finds both.
	"socks5://",
	"socks://",
	// http:// and https:// are here, but every match is put to
	// looksLikeHTTPProxyLink before it is accepted — see SplitConfigURLs. A
	// subscription link is the same scheme, and treating one as a node would turn
	// a single paste into hundreds of imaginary proxies.
	"https://",
	"http://",
}

// isHTTPScheme reports whether a candidate uses the one scheme that is shared
// with something that is not a node at all.
func isHTTPScheme(s string) bool {
	l := strings.ToLower(s)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// looseHostPort parses "host:port" tolerating trailing junk after the port
// (e.g. "1.2.3.4:443?" or "1.2.3.4:443@label🇬🇧") that real-world feeds glue on.
// The port is the leading digit run; the host is stripped of brackets/spaces.
func looseHostPort(s string) (host string, port int, ok bool) {
	s = strings.TrimSpace(s)
	h, portStr, err := net.SplitHostPort(s)
	if err != nil {
		i := strings.LastIndexByte(s, ':')
		if i < 0 {
			return "", 0, false
		}
		h, portStr = s[:i], s[i+1:]
	}
	j := 0
	for j < len(portStr) && portStr[j] >= '0' && portStr[j] <= '9' {
		j++
	}
	if j == 0 {
		return "", 0, false
	}
	p, _ := strconv.Atoi(portStr[:j])
	h = strings.TrimSpace(strings.Trim(h, "[]"))
	if h == "" || p <= 0 || p > 65535 {
		return "", 0, false
	}
	return h, p, true
}

// SplitFragment splits a node URL into the part before the '#name' fragment and
// the decoded name. Strip the fragment BEFORE url.Parse so a malformed name
// (e.g. a bad percent-escape like "%2v" some feeds produce) can't fail the parse.
func SplitFragment(raw string) (base, name string) {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		base = raw[:i]
		if dec, err := url.QueryUnescape(raw[i+1:]); err == nil {
			name = dec
		} else {
			name = raw[i+1:]
		}
		return base, name
	}
	return raw, ""
}

// base64Prefix returns the leading run of base64 characters (standard + URL-safe
// alphabets and padding). Used to drop trailing junk glued after a base64 body
// (e.g. a vmess link with "[name]@channel" appended after the JSON blob).
func base64Prefix(s string) string {
	i := 0
	for i < len(s) {
		c := s[i]
		if c == '=' {
			// Padding only appears at the end; consume it and stop, so junk glued
			// right after the padding (e.g. "==----必进") is dropped.
			for i < len(s) && s[i] == '=' {
				i++
			}
			break
		}
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '-' || c == '_' {
			i++
			continue
		}
		break
	}
	return s[:i]
}

// SplitConfigURLs extracts every proxy URL from a line, even when several are
// concatenated without whitespace (e.g. "ss://...#namevmess://...ss://..."), by
// splitting at each scheme boundary. "://" never appears inside a base64 vmess
// payload (':' isn't a base64 char), so a vmess body is never sliced. Trailing
// whitespace-delimited junk is trimmed from each segment.
func SplitConfigURLs(line string) []string {
	var starts []int
	// Whether the scan is inside the QUERY of the config it is currently in —
	// past its '?' and before its '#'. A scheme there is the value of a
	// parameter, not the start of another config, and cutting at it destroyed
	// two real-world shapes: a worker link carrying its upstream in the path
	// ("?path=/socks5://1.2.3.4:1080…", which became a broken vless plus an
	// imaginary socks5 proxy) and an ECH parameter naming a DoH server
	// ("&ech=…+https://dns.example/dns-query#name", which lost its name because
	// the fragment was cut away with the rest). Two configs really run together
	// meet at a fragment or at whitespace, both of which end the query.
	inQuery := false
	for i := 0; i < len(line); {
		matched := false
		for _, s := range NodeSchemes {
			if strings.HasPrefix(line[i:], s) {
				if inQuery && len(starts) > 0 {
					i += len(s) // a parameter value: skip it, do not cut here
					matched = true
					break
				}
				starts = append(starts, i)
				inQuery = false
				// Skip past the scheme so a sub-scheme isn't matched inside it
				// ("ss://" is a substring of "vmess://").
				i += len(s)
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		switch line[i] {
		case '?':
			inQuery = true
		case '#', ' ', '\t', '\r', '\n':
			inQuery = false
		}
		i++
	}
	if len(starts) == 0 {
		return nil
	}
	out := make([]string, 0, len(starts))
	for k, st := range starts {
		end := len(line)
		if k+1 < len(starts) {
			end = starts[k+1]
		}
		seg := line[st:end]
		// Split off the '#name' fragment first. The name may contain spaces (e.g.
		// "vless://…#By Ebra Sha 🧪"), but some feeds put a stray space BETWEEN the
		// config and its '#' ("…path=%2Fcmh #☁️ Anycast"). Only whitespace-separated
		// junk in the part BEFORE the fragment is dropped; the fragment is then
		// re-attached, so the name survives even with that stray space (previously
		// the fragment was cut off with the junk → the name fell back to the host).
		frag := ""
		if h := strings.IndexByte(seg, '#'); h >= 0 {
			frag = seg[h:] // "#name…" (keep, including the '#')
			seg = seg[:h]  // part before the fragment
		}
		if sp := strings.IndexAny(seg, " \t\r\n"); sp >= 0 {
			seg = seg[:sp]
		}
		if seg = strings.TrimSpace(seg); seg != "" {
			cfg := seg + frag
			// The one scheme that is also something else: a subscription link is
			// an http:// URL too, and turning one into a node would turn a paste
			// into hundreds of imaginary proxies. Only the endpoint shape passes.
			if isHTTPScheme(cfg) && !looksLikeHTTPProxyLink(cfg) {
				continue
			}
			out = append(out, cfg)
		}
	}
	return out
}

// LooksLikeNodeURL reports whether the given (already trimmed) line starts
// with any of the recognised proxy URL schemes.
func LooksLikeNodeURL(line string) bool {
	for _, s := range NodeSchemes {
		if strings.HasPrefix(line, s) {
			return true
		}
	}
	return false
}

// SchemeProtocol returns the protocol kind implied by a URL's scheme prefix
// (e.g. "trojan://…" → "trojan"), independent of whether the rest of the URL
// parses. Used to label configs that FAIL to parse: the scheme is still known,
// so a broken trojan:// link is tagged "trojan" instead of falling back to the
// UI's default ("vless"). Returns "" when no recognised scheme matches.
func SchemeProtocol(raw string) string {
	raw = strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(raw, "vless://"):
		return string(KindVLESS)
	case strings.HasPrefix(raw, "vmess://"):
		return string(KindVMess)
	case strings.HasPrefix(raw, "trojan://"):
		return string(KindTrojan)
	case strings.HasPrefix(raw, "ss://"):
		return string(KindSS)
	case strings.HasPrefix(raw, "hysteria2://"), strings.HasPrefix(raw, "hy2://"):
		return string(KindHysteria2)
	case strings.HasPrefix(raw, "tuic://"):
		return string(KindTUIC)
	case strings.HasPrefix(raw, "anytls://"):
		return string(KindAnyTLS)
	case strings.HasPrefix(raw, "hysteria://"):
		return string(KindHysteria)
	case strings.HasPrefix(raw, "wireguard://"), strings.HasPrefix(raw, "wg://"):
		return string(KindWireGuard)
	case strings.HasPrefix(raw, jsonScheme):
		return string(KindJSON)
	}
	return ""
}

// ParseNode is the dispatcher: it picks the right per-protocol parser based
// on the URL scheme and returns a unified *Node. Stage 0 only implements
// VLESS; other schemes return a "not implemented" error. Later stages fill
// in the other parsers.
func ParseNode(raw string) (*Node, error) {
	raw = strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(raw, jsonScheme):
		return parseJSONNode(raw)
	case strings.HasPrefix(raw, "wireguard://"), strings.HasPrefix(raw, "wg://"):
		p, err := parseWireGuard(raw)
		if err != nil {
			return nil, err
		}
		return &Node{
			Kind:      KindWireGuard,
			Raw:       raw,
			Name:      p.Name,
			Host:      p.Host,
			Port:      p.Port,
			Network:   "udp",
			Security:  "wireguard",
			WireGuard: p,
		}, nil
	case strings.HasPrefix(raw, "socks://"), strings.HasPrefix(raw, "socks5://"),
		strings.HasPrefix(raw, "http://"), strings.HasPrefix(raw, "https://"):
		p, err := parseProxyLink(raw)
		if err != nil {
			return nil, err
		}
		sec := "none"
		if p.TLS {
			sec = "tls"
		}
		return &Node{
			Kind:     p.Kind,
			Raw:      raw,
			Name:     p.Name,
			Host:     p.Host,
			Port:     p.Port,
			Network:  "tcp",
			Security: sec,
			Proxy:    p,
		}, nil
	case strings.HasPrefix(raw, "vless://"):
		p, err := parseVless(raw)
		if err != nil {
			return nil, err
		}
		return &Node{
			Kind:     KindVLESS,
			Raw:      raw,
			Name:     p.Name,
			Host:     p.Host,
			Port:     p.Port,
			Network:  p.Network,
			Security: p.Security,
			Vless:    p,
		}, nil
	case strings.HasPrefix(raw, "vmess://"):
		p, err := parseVmess(raw)
		if err != nil {
			return nil, err
		}
		return &Node{
			Kind:     KindVMess,
			Raw:      raw,
			Name:     p.Name,
			Host:     p.Host,
			Port:     p.Port,
			Network:  p.Network,
			Security: p.Security,
			Vmess:    p,
		}, nil
	case strings.HasPrefix(raw, "trojan://"):
		p, err := parseTrojan(raw)
		if err != nil {
			return nil, err
		}
		return &Node{
			Kind:     KindTrojan,
			Raw:      raw,
			Name:     p.Name,
			Host:     p.Host,
			Port:     p.Port,
			Network:  p.Network,
			Security: p.Security,
			Trojan:   p,
		}, nil
	case strings.HasPrefix(raw, "ss://"):
		p, err := parseShadowsocks(raw)
		if err != nil {
			return nil, err
		}
		// UI display: keep Kind="ss" for both legacy & SS2022 (the same xray
		// outbound handles both); the SS2022 distinction lives on SSParams.
		// `Security` shows the cipher method — more informative than "none"
		// for a protocol that *is* its cipher choice.
		return &Node{
			Kind:     KindSS,
			Raw:      raw,
			Name:     p.Name,
			Host:     p.Host,
			Port:     p.Port,
			Network:  "tcp",
			Security: p.Method,
			SS:       p,
		}, nil
	case strings.HasPrefix(raw, "hysteria2://"), strings.HasPrefix(raw, "hy2://"):
		p, err := parseHysteria2(raw)
		if err != nil {
			return nil, err
		}
		return &Node{
			Kind:      KindHysteria2,
			Raw:       raw,
			Name:      p.Name,
			Host:      p.Host,
			Port:      p.Port,
			Network:   p.Network,
			Security:  p.Security,
			Hysteria2: p,
		}, nil
	case strings.HasPrefix(raw, "tuic://"):
		p, err := parseTuic(raw)
		if err != nil {
			return nil, err
		}
		return &Node{
			Kind:     KindTUIC,
			Raw:      raw,
			Name:     p.Name,
			Host:     p.Host,
			Port:     p.Port,
			Network:  p.Network,
			Security: p.Security,
			TUIC:     p,
		}, nil
	case strings.HasPrefix(raw, "anytls://"):
		p, err := parseAnyTLS(raw)
		if err != nil {
			return nil, err
		}
		return &Node{
			Kind:     KindAnyTLS,
			Raw:      raw,
			Name:     p.Name,
			Host:     p.Host,
			Port:     p.Port,
			Network:  p.Network,
			Security: p.Security,
			AnyTLS:   p,
		}, nil
	case strings.HasPrefix(raw, "hysteria://"):
		p, err := parseHysteria(raw)
		if err != nil {
			return nil, err
		}
		return &Node{
			Kind:     KindHysteria,
			Raw:      raw,
			Name:     p.Name,
			Host:     p.Host,
			Port:     p.Port,
			Network:  p.Network,
			Security: p.Security,
			Hysteria: p,
		}, nil
	}
	return nil, fmt.Errorf("unsupported URL scheme")
}

// NodeBody returns the part of a node URL before the `#` fragment — i.e.
// the connection details (uuid@host:port?params, base64 blob for vmess,
// method:password@host:port for ss, …) without the human-readable name.
// Two configs with identical bodies but different names are functionally
// the same server/configuration, which is what dedup should compare on.
//
// Scheme-agnostic: works for vless/vmess/trojan/ss/hysteria2/tuic alike,
// because the `#fragment` convention is preserved by every scheme Vair
// supports.
func NodeBody(raw string) string {
	// Use the LAST `#` since query strings can technically contain a `#`
	// when malformed, and we want everything up to the fragment marker.
	if i := strings.LastIndex(raw, "#"); i >= 0 {
		return raw[:i]
	}
	return raw
}

// SetNodeName replaces the URL fragment of a node URL with the given
// (decoded) name, percent-encoding it as needed. Used by disambiguateNames
// so that copying a row puts the disambiguated name on the clipboard
// (otherwise "anycast - 3" reverts to plain "anycast" on paste).
//
// Scheme-agnostic, same caveats as NodeBody. Note: for vmess base64-JSON
// URLs the appended `#name` is honoured by the display layer (which reads
// node.Name), but the inner JSON "ps" field is not rewritten — that's fine
// for Vair's use because we never read the inner "ps" after parsing.
func SetNodeName(raw, name string) string {
	encoded := url.PathEscape(name)
	if i := strings.LastIndex(raw, "#"); i >= 0 {
		return raw[:i+1] + encoded
	}
	return raw + "#" + encoded
}

// FirstNonEmpty is the first of vals that is not "".
func FirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// SplitALPN turns a comma-separated ALPN list ("h3,h2") into a trimmed,
// empty-filtered slice. Returns nil for an empty/blank input so callers can
// apply a protocol-appropriate default.
func SplitALPN(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
