package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ─────────────────────────── protocol kinds ─────────────────────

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

// nodeSchemes lists the URL schemes Vair recognises as proxy node URLs. The
// list is consulted by the fetch / parse path to decide whether a line is a
// candidate node. Order doesn't matter for prefix matching, but for the
// "earliest match in a line" scan it doesn't either — we pick whichever
// scheme appears earliest.
var nodeSchemes = []string{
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
	// looksLikeHTTPProxyLink before it is accepted — see splitConfigURLs. A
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

// splitFragment splits a node URL into the part before the '#name' fragment and
// the decoded name. Strip the fragment BEFORE url.Parse so a malformed name
// (e.g. a bad percent-escape like "%2v" some feeds produce) can't fail the parse.
func splitFragment(raw string) (base, name string) {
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

// splitConfigURLs extracts every proxy URL from a line, even when several are
// concatenated without whitespace (e.g. "ss://...#namevmess://...ss://..."), by
// splitting at each scheme boundary. "://" never appears inside a base64 vmess
// payload (':' isn't a base64 char), so a vmess body is never sliced. Trailing
// whitespace-delimited junk is trimmed from each segment.
func splitConfigURLs(line string) []string {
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
		for _, s := range nodeSchemes {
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

// looksLikeNodeURL reports whether the given (already trimmed) line starts
// with any of the recognised proxy URL schemes.
func looksLikeNodeURL(line string) bool {
	for _, s := range nodeSchemes {
		if strings.HasPrefix(line, s) {
			return true
		}
	}
	return false
}

// schemeProtocol returns the protocol kind implied by a URL's scheme prefix
// (e.g. "trojan://…" → "trojan"), independent of whether the rest of the URL
// parses. Used to label configs that FAIL to parse: the scheme is still known,
// so a broken trojan:// link is tagged "trojan" instead of falling back to the
// UI's default ("vless"). Returns "" when no recognised scheme matches.
func schemeProtocol(raw string) string {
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

// parseNode is the dispatcher: it picks the right per-protocol parser based
// on the URL scheme and returns a unified *Node. Stage 0 only implements
// VLESS; other schemes return a "not implemented" error. Later stages fill
// in the other parsers.
func parseNode(raw string) (*Node, error) {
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

// ─────────────────────────── VLESS params + parser ──────────────

type VlessParams struct {
	StreamParams
	Raw  string
	UUID string
	Host string
	Port int
	Name string
	Flow string
	// Encryption is VLESS Encryption (encryption=mlkem768x25519plus.…), or
	// "none"/"" for none. A link with real encryption may run without TLS even
	// to a public address — on xray only: sing-box does not implement it.
	Encryption string
}

// hasVlessEncryption reports whether the link uses VLESS Encryption.
func (p *VlessParams) hasVlessEncryption() bool {
	return p != nil && p.Encryption != "" && !strings.EqualFold(p.Encryption, "none")
}

func parseVless(raw string) (*VlessParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "vless://") {
		return nil, fmt.Errorf("not a vless URL")
	}
	base, name := splitFragment(raw)
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &VlessParams{Raw: raw}
	p.UUID = u.User.Username()
	p.Host = u.Hostname()
	if p.Host == "" {
		return nil, fmt.Errorf("empty host")
	}
	if port := u.Port(); port == "" {
		p.Port = 443
	} else if p.Port, err = strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("bad port: %w", err)
	}
	p.Name = name
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	q := u.Query()
	p.StreamParams = parseStreamQuery(q, "none")
	p.Flow = q.Get("flow")
	p.Encryption = strings.TrimSpace(q.Get("encryption"))
	return p, nil
}

// ─────────────────────────── Trojan params + parser ─────────────

// TrojanParams holds parsed parameters of a `trojan://` URL.
//
// URL grammar (de-facto, no RFC): trojan://password@host:port?security=tls&sni=...&type=ws&path=...&host=...&alpn=...&fp=...&allowInsecure=0#name
//   - The password sits in the URL userinfo (no username component).
//   - `security` defaults to `tls` (Trojan is TLS-only by design — running it
//     over plain TCP defeats its purpose), unlike VLESS which defaults to `none`.
//   - `type` (network) defaults to `tcp`. WS/gRPC/h2 variants exist in xray
//     and reuse the same streamSettings as VLESS.
//   - REALITY is technically supported by xray for Trojan but extremely rare
//     in the wild; we still parse `pbk`/`sid`/`spx` for symmetry.
type TrojanParams struct {
	StreamParams
	Raw      string
	Password string
	Host     string
	Port     int
	Name     string
}

func parseTrojan(raw string) (*TrojanParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "trojan://") {
		return nil, fmt.Errorf("not a trojan URL")
	}

	// Hand-parse the URL instead of relying on net/url. Real-world trojan
	// passwords routinely contain characters that break url.Parse: '#'
	// (taken as fragment delimiter), '<', '[', "'", '?' etc. Example:
	//   trojan://8r<[9'l6hAO#8ZQi@host:port?...#@Name
	// url.Parse on that string mis-locates the fragment and the userinfo,
	// and the whole config gets rejected. We carve up the string by hand
	// using the known grammar:  PASSWORD @ HOST [: PORT] [? QUERY] [# NAME]
	body := raw[len("trojan://"):]

	// 1) Fragment (name). If a '?' exists, the real fragment starts at the
	//    first '#' AFTER the '?', so '#' embedded in the password is safe.
	//    Without a '?', fall back to the last '#' as the fragment delimiter.
	var fragment string
	if qIdx := strings.Index(body, "?"); qIdx >= 0 {
		if h := strings.Index(body[qIdx:], "#"); h >= 0 {
			fragment = body[qIdx+h+1:]
			body = body[:qIdx+h]
		}
	} else if h := strings.LastIndex(body, "#"); h >= 0 {
		fragment = body[h+1:]
		body = body[:h]
	}

	// 2) Query string.
	var rawQuery string
	if qIdx := strings.Index(body, "?"); qIdx >= 0 {
		rawQuery = body[qIdx+1:]
		body = body[:qIdx]
	}

	// 3) PASSWORD @ HOST[:PORT]. The host cannot contain '@', so the LAST
	//    '@' bounds the password — any '@' inside the password is fine.
	atIdx := strings.LastIndex(body, "@")
	if atIdx < 0 {
		return nil, fmt.Errorf("missing '@' in trojan URL")
	}
	password := body[:atIdx]
	hostport := body[atIdx+1:]
	if password == "" {
		return nil, fmt.Errorf("empty password")
	}
	// Decode percent-escapes if the URL was RFC-encoded; otherwise keep raw.
	if dec, err := url.PathUnescape(password); err == nil {
		password = dec
	}

	// Some real-world trojan URLs include a stray "/" or even a real path
	// after host:port (e.g. trojan://pw@host:2086/?type=ws...). The path
	// segment isn't meaningful for trojan transport — strip it before
	// splitting host:port, otherwise we'd hand net.SplitHostPort a port
	// like "2086/" and strconv.Atoi would fail with "invalid syntax".
	if slashIdx := strings.Index(hostport, "/"); slashIdx >= 0 {
		hostport = hostport[:slashIdx]
	}

	// 4) host:port (with IPv6-in-brackets support via net.SplitHostPort).
	host, portStr, hpErr := net.SplitHostPort(hostport)
	if hpErr != nil {
		host = hostport
		portStr = ""
	}
	if host == "" {
		return nil, fmt.Errorf("empty host")
	}
	port := 443
	if portStr != "" {
		n, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("bad port: %w", err)
		}
		port = n
	}

	// 5) Query parameters. ParseQuery tolerates un-encoded values.
	q, _ := url.ParseQuery(rawQuery)

	// 6) Visible name from the fragment (percent-decoded if applicable).
	name := fragment
	if dec, err := url.PathUnescape(name); err == nil {
		name = dec
	}

	p := &TrojanParams{
		Raw:      raw,
		Password: password,
		Host:     host,
		Port:     port,
		Name:     name,
	}
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	// Trojan defaults to TLS (its whole reason for existing). Only override
	// if the URL explicitly says otherwise.
	p.StreamParams = parseStreamQuery(q, "tls")
	return p, nil
}

// ─────────────────────────── VMess params + parser ──────────────
//
// VMess has two URL forms in the wild:
//
//   1. base64-of-JSON: `vmess://<base64 of {"v":2,"ps":...,"add":...}>`
//      This is what 99% of subscription feeds emit. JSON keys are short
//      single-letter / lowercase strings. `port` and `aid` may be sent as
//      either int or string depending on the producer, so we type-switch.
//
//   2. Standard-URI variant: `vmess://uuid@host:port?type=...&host=...#name`
//      Less common but supported by some Android clients. Mirrors the VLESS
//      URI shape exactly. We fall through to this form when base64 decoding
//      fails OR the decoded blob doesn't look like JSON.
//
// VmessParams.AlterID defaults to 0 (AEAD mode); ancient VMess deployments
// used non-zero alterId for the legacy MD5-based auth which is deprecated.
// xray still accepts it via the `users[].alterId` field.

type VmessParams struct {
	// Security here is transport-layer security: none / tls (VMess has no
	// REALITY). HeaderType is the tcp disguise, and the mKCP one.
	StreamParams
	Raw     string
	UUID    string
	Host    string
	Port    int
	Name    string
	AlterID int
	Scy     string // user encryption: auto / none / aes-128-gcm / chacha20-poly1305
}

// vmessLink mirrors the JSON layout that form carries. `Port` and `Aid` are
// `any` so we can accept either int or string values without unmarshalling
// errors — some producers write "443", others write 443.
type vmessLink struct {
	V    any    `json:"v"`
	Ps   string `json:"ps"`
	Add  string `json:"add"`
	Port any    `json:"port"`
	ID   string `json:"id"`
	Aid  any    `json:"aid"`
	Scy  string `json:"scy"`
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host"`
	Path string `json:"path"`
	// TLS is `any`: some feeds write a bool (`"tls": false`) or number instead of
	// the usual string ("tls" / "" / "none"). A string field would fail the whole
	// JSON unmarshal and the config would be wrongly rejected ("empty uuid").
	TLS  any    `json:"tls"`
	SNI  string `json:"sni"`
	ALPN string `json:"alpn"`
	FP   string `json:"fp"`
	// What v2rayN writes besides: the certificate check switched off
	// ("insecure", "1"/"0" or a bool), and the pin and the name to check it
	// against. Omitted when empty, so a link the edit form writes is unchanged
	// for a server that has none of them.
	Insecure any    `json:"insecure,omitempty"`
	PCS      string `json:"pcs,omitempty"`
	VCN      string `json:"vcn,omitempty"`
}

func parseVmess(raw string) (*VmessParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "vmess://") {
		return nil, fmt.Errorf("not a vmess URL")
	}
	// Strip scheme + optional fragment (some producers append #name after
	// the base64 blob; that fragment is decorative — the inner JSON's "ps"
	// is authoritative for links of this form).
	body := nodeBody(raw[len("vmess://"):])
	body = strings.TrimSpace(body)
	frag := ""
	if i := strings.LastIndex(raw, "#"); i >= 0 {
		// Decode the fragment if present (overrides ps when set).
		if dec, err := url.QueryUnescape(raw[i+1:]); err == nil {
			frag = dec
		}
	}

	// Try base64-of-JSON first (the common form). Match fetchURL's tolerant
	// 4-variant decoder so URL-safe alphabets and missing padding both work.
	if p, err := tryParseVmessBase64(raw, body, frag); err == nil {
		return p, nil
	}
	// Fall back to standard-URI form.
	return tryParseVmessStandardURI(raw, frag)
}

func tryParseVmessBase64(raw, body, fragName string) (*VmessParams, error) {
	// Drop trailing junk glued after the base64 body (e.g. "[name]@channel"),
	// which would otherwise fail the decode and fall through to the URI parser.
	body = base64Prefix(strings.TrimSpace(body))
	var decoded []byte
	var err error
	// Try in this order: std → std-no-pad → URL → URL-no-pad. Same set as fetchURL.
	for _, dec := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
	} {
		if decoded, err = dec(body); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("vmess base64: %w", err)
	}
	var l vmessLink
	if err := json.Unmarshal(decoded, &l); err != nil {
		return nil, fmt.Errorf("vmess json: %w", err)
	}
	if l.ID == "" || l.Add == "" {
		return nil, fmt.Errorf("vmess: missing id/add")
	}
	p := &VmessParams{
		Raw:  raw,
		UUID: l.ID,
		Host: l.Add,
		Scy:  strings.ToLower(strings.TrimSpace(l.Scy)),
		StreamParams: StreamParams{
			Network:          strings.ToLower(strings.TrimSpace(l.Net)),
			Path:             l.Path,
			Host2:            l.Host,
			ServiceName:      l.Path, // grpc producers cram serviceName into "path"
			SNI:              l.SNI,
			ALPN:             l.ALPN,
			Fingerprint:      l.FP,
			HeaderType:       strings.ToLower(strings.TrimSpace(l.Type)),
			AllowInsecure:    truthyFlag(l.Insecure),
			PinnedCertSHA256: strings.TrimSpace(l.PCS),
			VerifyCertName:   strings.TrimSpace(l.VCN),
		},
	}
	if p.Network == "" {
		p.Network = "tcp"
	}
	// "type" and "path" mean a different thing per transport (v2rayN's
	// reading): for mKCP "type" is the disguise and "path" the seed; for xhttp
	// and gRPC "type" is the mode, and for gRPC "host" is the :authority. Path,
	// Host2 and HeaderType keep what the link wrote — the identity of a link
	// (dedup.go) was built from them before these were read.
	switch streamNetwork(p.Network) {
	case "kcp":
		p.Seed = l.Path
	case "xhttp":
		p.Mode = strings.TrimSpace(l.Type)
	case "grpc":
		p.Mode = strings.TrimSpace(l.Type)
		p.Authority = strings.TrimSpace(l.Host)
	}
	if p.Scy == "" {
		p.Scy = "auto"
	}
	p.Port = anyToInt(l.Port, 443)
	p.AlterID = anyToInt(l.Aid, 0)
	// security: TLS on/off. Producers use "tls" / "" / "none" / "xtls" etc.
	tls := strings.ToLower(strings.TrimSpace(anyToStr(l.TLS)))
	if tls == "tls" || tls == "reality" || tls == "xtls" {
		p.Security = "tls"
	} else {
		p.Security = "none"
	}
	// Name: explicit fragment beats inline ps (the fragment is the editable
	// display label after a `disambiguateNames` rename, so respect it).
	if fragName != "" {
		p.Name = fragName
	} else if l.Ps != "" {
		p.Name = l.Ps
	} else {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	return p, nil
}

func tryParseVmessStandardURI(raw, fragName string) (*VmessParams, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("vmess url.Parse: %w", err)
	}
	p := &VmessParams{Raw: raw}
	p.UUID = u.User.Username()
	if p.UUID == "" {
		return nil, fmt.Errorf("vmess: empty uuid")
	}
	p.Host = u.Hostname()
	if p.Host == "" {
		return nil, fmt.Errorf("vmess: empty host")
	}
	if port := u.Port(); port == "" {
		p.Port = 443
	} else if p.Port, err = strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("vmess bad port: %w", err)
	}
	q := u.Query()
	get := func(k string) string { return q.Get(k) }
	p.StreamParams = parseStreamQuery(q, "none")
	// A VMess URI sometimes carries `security` and sometimes `encryption` for
	// the same thing, depending on what produced it — accept either.
	tls := strings.ToLower(get("security"))
	if tls == "" {
		tls = strings.ToLower(get("encryption"))
	}
	if tls == "tls" || tls == "reality" || tls == "xtls" {
		p.Security = "tls"
	} else {
		p.Security = "none"
	}
	// VMess has no REALITY: whatever its link says, the stream is TLS or
	// nothing, so REALITY's keys are not read off it.
	p.PublicKey, p.ShortID, p.SpiderX, p.Mldsa65Verify = "", "", "", ""
	p.Scy = strings.ToLower(get("scy"))
	if p.Scy == "" {
		p.Scy = "auto"
	}
	if aid := get("aid"); aid != "" {
		if v, err := strconv.Atoi(aid); err == nil {
			p.AlterID = v
		}
	}
	if fragName != "" {
		p.Name = fragName
	} else if u.Fragment != "" {
		p.Name = u.Fragment
	} else {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	return p, nil
}

// anyToInt extracts an int from a JSON value that could be a float64 (the
// default for JSON numbers in Go) or a string (when the producer over-quoted).
func anyToInt(v any, dflt int) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return dflt
		}
		if n, err := strconv.Atoi(s); err == nil {
			return n
		}
	}
	return dflt
}

// anyToStr coerces a JSON value that should be a string but may arrive as a bool
// or number (some vmess feeds write `"tls": false`). For booleans true → "tls".
func anyToStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "tls"
		}
		return ""
	case float64:
		if x != 0 {
			return "tls"
		}
		return ""
	}
	return ""
}

// ─────────────────────────── Shadowsocks params + parser ───────
//
// Shadowsocks has *four* common URL shapes — historical baggage from a
// decade of clients that each invented their own variant:
//
//   1. SIP002 (the spec):       ss://BASE64URL(method:password)@host:port[/?plugin=...]#name
//   2. SS2022 plain:            ss://method:password@host:port[/?plugin=...]#name
//   3. Legacy whole-base64:     ss://BASE64(method:password@host:port)#name
//      (Old form, predates SIP002 — userinfo+hostport are encoded together.)
//   4. Plugin SIP002:           same as (1) but with a populated ?plugin=
//      query whose value is "plugin-name;opt=val;...".
//
// SS2022 is distinguished from legacy SS purely by the cipher *method*
// prefix: "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
// "2022-blake3-chacha20-poly1305". xray-core uses the same outbound stanza
// for both, so internally there's no separate Kind — SSParams.IsSS2022 is
// just a UI flag.
//
// Plugin transports (obfs-local, v2ray-plugin, shadow-tls, …) need an
// external plugin binary that xray-core does not ship and Vair does not
// bundle. We still parse the plugin field so dedup matches the canonical
// SIP002 spelling, but we set UnsupportedPlugin so the UI can warn and
// the connect path can fail-fast rather than spawning xray with a stripped
// config that would silently try plain TCP and get banned by DPI.

type SSParams struct {
	Raw               string
	Method            string
	Password          string
	Host              string
	Port              int
	Name              string
	IsSS2022          bool
	PluginName        string // raw plugin name part of "plugin=name;opts"
	PluginOpts        string // raw opts part (everything after the first ";")
	UnsupportedPlugin bool
}

// parseShadowsocks accepts all four common ss:// URL forms (see SSParams).
//
// Strategy:
//  1. Strip prefix + URL fragment (#name) + query (?plugin=...).
//  2. If body contains '@', it's SIP002 / SS2022-plain. Split at the LAST
//     '@' (password may contain '@'), validate hostport via net.SplitHostPort,
//     then try userinfo as plain "method:password" first; fall back to a
//     base64-decode if the candidate method doesn't look like a method name.
//  3. Otherwise treat the whole body as legacy BASE64(method:password@host:port).
//  4. If a plugin= query is present, flag UnsupportedPlugin.
func parseShadowsocks(raw string) (*SSParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "ss://") {
		return nil, fmt.Errorf("not a ss URL")
	}
	body := raw[len("ss://"):]

	// Fragment (#name) — extracted before the query split because some
	// producers put the name after the query, others before. The LAST '#'
	// is authoritative since the body never legitimately contains a '#'.
	name := ""
	if i := strings.LastIndex(body, "#"); i >= 0 {
		if dec, err := url.QueryUnescape(body[i+1:]); err == nil {
			name = dec
		} else {
			name = body[i+1:]
		}
		body = body[:i]
	}

	// Query (?plugin=...&...). SIP002 puts the query *before* the fragment,
	// so this runs second.
	queryStr := ""
	if i := strings.Index(body, "?"); i >= 0 {
		queryStr = body[i+1:]
		body = body[:i]
	}
	// SIP002 sometimes inserts a trailing '/' between hostport and '?'.
	body = strings.TrimSuffix(body, "/")

	p := &SSParams{Raw: raw, Name: name}

	if strings.Contains(body, "@") {
		// SIP002 or SS2022-plain. Try the LAST '@' first (the password may contain
		// '@'); if the part after it isn't a valid host:port, fall back to the
		// FIRST '@' (covers base64 userinfo + a junk "@label" glued after the port).
		idx := strings.LastIndex(body, "@")
		userinfo := body[:idx]
		host, port, ok := looseHostPort(body[idx+1:])
		if !ok {
			if fi := strings.IndexByte(body, '@'); fi >= 0 && fi != idx {
				if h, pt, ok2 := looseHostPort(body[fi+1:]); ok2 {
					userinfo, host, port, ok = body[:fi], h, pt, true
				}
			}
		}
		if !ok {
			return nil, fmt.Errorf("ss: bad host:port")
		}
		p.Host = host
		p.Port = port

		// Userinfo may be percent-encoded by some feeds — notably the ':'
		// between method and password as %3A (e.g. "aes-128-gcm%3Apass").
		// Decode first so the plain "method:password" split below sees the
		// real ':'. Keep the raw form as a fallback in case the producer
		// percent-escaped base64 padding instead.
		userDecoded := userinfo
		if dec, err := url.QueryUnescape(userinfo); err == nil {
			userDecoded = dec
		}
		// Plain first (covers SS2022, SIP002-plain, and any feed that left the
		// method:password readable — possibly %-encoded). Try the decoded form,
		// then the raw, before falling back to base64.
		if m, pw, ok := splitMethodPassword(userDecoded); ok {
			p.Method, p.Password = m, pw
		} else if m, pw, ok := splitMethodPassword(userinfo); ok {
			p.Method, p.Password = m, pw
		} else {
			// Base64(method:password). The spec mandates BASE64URL but real-world
			// feeds sometimes %-escape '+', '/', '=', so try the percent-decoded
			// candidate.
			decoded, err := ssDecodeBase64(userDecoded)
			if err != nil {
				return nil, fmt.Errorf("ss: userinfo neither plain nor base64: %w", err)
			}
			m, pw, ok := splitMethodPassword(decoded)
			if !ok {
				return nil, fmt.Errorf("ss: decoded userinfo missing ':' or bad method")
			}
			p.Method, p.Password = m, pw
		}
	} else {
		// Legacy whole-base64: BASE64(method:password@host:port).
		decoded, err := ssDecodeBase64(body)
		if err != nil {
			return nil, fmt.Errorf("ss: whole-base64 decode failed: %w", err)
		}
		// Password may contain '@', so split on the LAST '@'.
		at := strings.LastIndex(decoded, "@")
		if at < 0 {
			return nil, fmt.Errorf("ss: legacy form missing '@'")
		}
		userinfo := decoded[:at]
		host, port, hpOK := looseHostPort(decoded[at+1:])
		if !hpOK {
			return nil, fmt.Errorf("ss: legacy bad host:port")
		}
		m, pw, ok := splitMethodPassword(userinfo)
		if !ok {
			return nil, fmt.Errorf("ss: legacy userinfo missing ':' or bad method")
		}
		p.Method, p.Password = m, pw
		p.Host = host
		p.Port = port
	}

	if p.Host == "" {
		return nil, fmt.Errorf("ss: empty host")
	}
	if p.Method == "" {
		return nil, fmt.Errorf("ss: empty method")
	}
	// Cipher names are case-insensitive; both engines want them lower-case.
	p.Method = strings.ToLower(p.Method)
	p.IsSS2022 = strings.HasPrefix(p.Method, "2022-blake3-")

	// Plugin handling — parse, record, and flag unsupported. We don't reject
	// the URL outright: the row should appear in the table so the user knows
	// the feed contains plugin nodes (and we keep dedup keys stable).
	//
	// SIP002 says ';' inside the plugin value MUST be percent-encoded, but
	// many real-world feeds omit the encoding ("plugin=obfs-local;obfs=tls"
	// instead of "plugin=obfs-local%3Bobfs%3Dtls"). url.ParseQuery returns
	// an error on raw ';' in Go 1.17+, so extract the plugin value manually
	// — scan from "plugin=" up to the next '&' (real query separator).
	if i := strings.Index(queryStr, "plugin="); i >= 0 {
		rest := queryStr[i+len("plugin="):]
		end := strings.Index(rest, "&")
		var rawPlugin string
		if end < 0 {
			rawPlugin = rest
		} else {
			rawPlugin = rest[:end]
		}
		if dec, err := url.QueryUnescape(rawPlugin); err == nil {
			rawPlugin = dec
		}
		if rawPlugin != "" {
			parts := strings.SplitN(rawPlugin, ";", 2)
			p.PluginName = parts[0]
			if len(parts) > 1 {
				p.PluginOpts = parts[1]
			}
			p.UnsupportedPlugin = true
		}
	}

	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	return p, nil
}

// splitMethodPassword splits "method:password" into (method, password, true).
// Method names use only [A-Za-z0-9_-] so they never contain ':' — splitting
// on the first ':' is unambiguous. Returns false if the input lacks a ':',
// or if the candidate method contains characters outside the method-name
// alphabet (a strong signal that the input is actually base64-encoded
// userinfo: '+', '/', '=' are illegal in method names but mandatory in
// std-base64, and '.' / ' ' don't appear in either).
func splitMethodPassword(s string) (method, password string, ok bool) {
	i := strings.Index(s, ":")
	if i <= 0 || i == len(s)-1 {
		return "", "", false
	}
	m := s[:i]
	for _, r := range m {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return "", "", false
		}
	}
	return m, s[i+1:], true
}

// ssDecodeBase64 tolerantly decodes a Shadowsocks base64 string. Different
// generators emit different alphabet/padding combos: std+pad, std-no-pad,
// url-safe+pad, url-safe-no-pad. Try all four; return the first success.
func ssDecodeBase64(s string) (string, error) {
	var (
		out []byte
		err error
	)
	for _, dec := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
	} {
		if out, err = dec(s); err == nil {
			return string(out), nil
		}
	}
	return "", err
}

// ─────────────────────────── Hysteria2 params + parser ──────────
//
// Hysteria2 is a QUIC/HTTP-3 based protocol handled by sing-box (xray-core
// has no usable Hysteria2 outbound). De-facto URL grammar:
//
//   hysteria2://auth@host:port?obfs=salamander&obfs-password=...&sni=...
//              &insecure=1&pinSHA256=...&alpn=h3#name
//
// `hy2://` is an accepted alias for the same scheme. The userinfo is the
// auth string (sing-box calls it "password"); it may itself contain a ':'
// so we rejoin user:pass exactly like Trojan. Hysteria2 always runs over
// TLS — there is no plaintext mode — so Security is hard-coded to "tls"
// and Network to "quic" for the UI.

type Hysteria2Params struct {
	Raw          string
	Password     string // auth string (sing-box "password")
	Host         string
	Port         int
	Name         string
	SNI          string
	ALPN         string // comma-separated; defaults to h3 at outbound build time
	Insecure     bool
	ObfsType     string // e.g. "salamander"; empty = no obfuscation
	ObfsPassword string
	PinSHA256    string // certificate pin; parsed for completeness/display
	Ports        string // port hopping (mport= / ports=): "20000-30000,443"
	Network      string // UI display: always "quic"
	Security     string // UI display: always "tls"
}

func parseHysteria2(raw string) (*Hysteria2Params, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "hysteria2://") && !strings.HasPrefix(raw, "hy2://") {
		return nil, fmt.Errorf("not a hysteria2 URL")
	}
	// Canonicalise the hy2:// alias so url.Parse sees one scheme. The scheme
	// string is irrelevant past parsing — we dispatch on Node.Kind.
	if strings.HasPrefix(raw, "hy2://") {
		raw = "hysteria2://" + strings.TrimPrefix(raw, "hy2://")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &Hysteria2Params{Raw: raw, Network: "quic", Security: "tls"}
	// Auth lives in userinfo. Like Trojan, accept both "auth@host" and
	// "user:pass@host" — rejoin so a literal ':' in the auth survives.
	if u.User != nil {
		if pw, has := u.User.Password(); has && pw != "" {
			p.Password = u.User.Username() + ":" + pw
		} else {
			p.Password = u.User.Username()
		}
	}
	if p.Password == "" {
		return nil, fmt.Errorf("empty auth/password")
	}
	p.Host = u.Hostname()
	if p.Host == "" {
		return nil, fmt.Errorf("empty host")
	}
	if port := u.Port(); port == "" {
		p.Port = 443
	} else if p.Port, err = strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("bad port: %w", err)
	}
	p.Name = u.Fragment
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	q := u.Query()
	get := func(k string) string { return q.Get(k) }
	p.SNI = get("sni")
	p.ALPN = get("alpn")
	// insecure / allowInsecure, "1" or "true" — all seen in the wild.
	p.Insecure = get("insecure") == "1" || get("insecure") == "true" ||
		get("allowInsecure") == "1" || get("allowInsecure") == "true"
	p.ObfsType = get("obfs")
	p.ObfsPassword = firstNonEmpty(get("obfs-password"), get("obfsParam"))
	p.PinSHA256 = get("pinSHA256")
	p.Ports = strings.TrimSpace(firstNonEmpty(get("mport"), get("ports")))
	return p, nil
}

// ─────────────────────────── TUIC params + parser ───────────────
//
// TUIC v5 is a QUIC-based protocol handled by sing-box (xray-core has no
// TUIC outbound). De-facto URL grammar:
//
//   tuic://uuid:password@host:port?congestion_control=bbr
//          &udp_relay_mode=native&alpn=h3&sni=...&allow_insecure=1#name
//
// Unlike Trojan/Hysteria2 the userinfo is a real `uuid:password` pair, so
// the std-lib splits it for us: u.User.Username() → uuid, Password() →
// password. TUIC always runs over TLS, so Security is hard-coded "tls" and
// Network "quic" for the UI.

type TuicParams struct {
	Raw               string
	UUID              string
	Password          string
	Host              string
	Port              int
	Name              string
	SNI               string
	ALPN              string // comma-separated; sing-box REQUIRES non-empty — defaulted to h3 at build time
	Insecure          bool
	CongestionControl string // e.g. "bbr"; empty = sing-box default (cubic)
	UDPRelayMode      string // "native" | "quic"; empty = sing-box default
	Network           string // UI display: always "quic"
	Security          string // UI display: always "tls"
}

func parseTuic(raw string) (*TuicParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "tuic://") {
		return nil, fmt.Errorf("not a tuic URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &TuicParams{Raw: raw, Network: "quic", Security: "tls"}
	if u.User != nil {
		p.UUID = u.User.Username()
		if pw, has := u.User.Password(); has {
			p.Password = pw
		}
	}
	if p.UUID == "" {
		return nil, fmt.Errorf("empty uuid")
	}
	p.Host = u.Hostname()
	if p.Host == "" {
		return nil, fmt.Errorf("empty host")
	}
	if port := u.Port(); port == "" {
		p.Port = 443
	} else if p.Port, err = strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("bad port: %w", err)
	}
	p.Name = u.Fragment
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	q := u.Query()
	get := func(k string) string { return q.Get(k) }
	p.SNI = get("sni")
	p.ALPN = get("alpn")
	p.Insecure = get("allow_insecure") == "1" || get("allow_insecure") == "true" ||
		get("insecure") == "1" || get("insecure") == "true" ||
		get("allowInsecure") == "1" || get("allowInsecure") == "true"
	p.CongestionControl = get("congestion_control")
	p.UDPRelayMode = get("udp_relay_mode")
	return p, nil
}

// ─────────────────────────── DNS pre-resolution ─────────────────

// preResolveVPNHost replaces p.Host (a domain) with a resolved IPv4
// address using Go's default resolver. The original hostname is moved
// to p.SNI so TLS still uses the right server name in its handshake
// — without this, certificate validation against an IP would fail.
//
// Why we do this even when DNS leak protection is off:
//   - Eliminates one DNS lookup that would happen inside xray, which
//     is harder to control or surface errors from.
//   - Makes the kill-switch / strict_route case actually startable —
//     when strict_route is on, sing-box's WFP filter would block
//     xray's UDP/53 probe to the OS resolver.
//   - No behaviour change for IP-only servers — pre-resolve is a
//     no-op.
//   - No behaviour change for TLS — SNI keeps the original domain.
//
// Static hosts take precedence over DNS. They're checked first so the
// user can pin a VPN server IP even when DNS resolution is broken.
//
// preResolveHost dispatches by Node.Kind to mutate the right discriminated
// union's Host/SNI fields. Each protocol's params carry their own copies,
// so the dispatcher writes through whichever pointer the parser populated.
func preResolveHost(n *Node) error {
	if n == nil {
		return nil
	}
	// A TLS link without sni= presents the Host header's name, as v2rayN does
	// (StreamParams.tlsServerName) — before the server's address can be put
	// there below, which would otherwise win.
	if sp := n.stream(); sp != nil && sp.Security == "tls" && sp.SNI == "" {
		sp.SNI = sp.tlsServerName()
	}
	switch n.Kind {
	case KindVLESS:
		if n.Vless == nil {
			return nil
		}
		if err := resolveHostIntoSNI(&n.Vless.Host, &n.Vless.SNI); err != nil {
			return err
		}
		n.Host = n.Vless.Host
	case KindTrojan:
		if n.Trojan == nil {
			return nil
		}
		if err := resolveHostIntoSNI(&n.Trojan.Host, &n.Trojan.SNI); err != nil {
			return err
		}
		n.Host = n.Trojan.Host
	case KindVMess:
		if n.Vmess == nil {
			return nil
		}
		if err := resolveHostIntoSNI(&n.Vmess.Host, &n.Vmess.SNI); err != nil {
			return err
		}
		n.Host = n.Vmess.Host
	case KindSS:
		if n.SS == nil {
			return nil
		}
		// Shadowsocks doesn't use TLS so there's no SNI field to preserve —
		// we just resolve the host in place and pass nil for the SNI sink.
		if err := resolveHostIntoSNI(&n.SS.Host, nil); err != nil {
			return err
		}
		n.Host = n.SS.Host
	case KindHysteria2:
		if n.Hysteria2 == nil {
			return nil
		}
		// Hysteria2 is QUIC-over-TLS: carry the original hostname into SNI
		// (sing-box writes it to tls.server_name) so the cert still
		// validates after the host is swapped for a numeric IP.
		if err := resolveHostIntoSNI(&n.Hysteria2.Host, &n.Hysteria2.SNI); err != nil {
			return err
		}
		n.Host = n.Hysteria2.Host
	case KindTUIC:
		if n.TUIC == nil {
			return nil
		}
		// TUIC is QUIC-over-TLS — same SNI carry-over as Hysteria2.
		if err := resolveHostIntoSNI(&n.TUIC.Host, &n.TUIC.SNI); err != nil {
			return err
		}
		n.Host = n.TUIC.Host
	case KindAnyTLS:
		if n.AnyTLS == nil {
			return nil
		}
		// TLS over TCP: the server's name goes on in SNI, as for Hysteria2.
		if err := resolveHostIntoSNI(&n.AnyTLS.Host, &n.AnyTLS.SNI); err != nil {
			return err
		}
		n.Host = n.AnyTLS.Host
	case KindHysteria:
		if n.Hysteria == nil {
			return nil
		}
		// QUIC over TLS — the same SNI carry-over as Hysteria2.
		if err := resolveHostIntoSNI(&n.Hysteria.Host, &n.Hysteria.SNI); err != nil {
			return err
		}
		n.Host = n.Hysteria.Host
	case KindJSON:
		if n.JSON == nil {
			return nil
		}
		if err := preResolveJSON(n.JSON); err != nil {
			return err
		}
		n.Host = n.JSON.Host
	}
	return nil
}

// resolveHostIntoSNI is the protocol-agnostic core of preResolveHost: takes
// pointers to a host and an SNI field, replaces the host in-place with an
// IPv4 literal, and preserves the original hostname in SNI (only if SNI was
// previously empty) so TLS still validates against the right cert.
// serverResolver is the pure-Go resolver: see resolveHostIntoSNI.
var serverResolver = &net.Resolver{PreferGo: true}

// lookupServerIP resolves a VPN server's name, the one lookup that has to
// happen before there is a tunnel.
//
// With DNS leak protection on, through the resolver the Bootstrap DNS setting
// names (Quad9 unless changed) — which is what that setting says it is for.
// This lookup used to go to the system's resolvers, the provider's as a rule,
// whatever the setting said. If that resolver does not answer, the system's
// are asked, the log says so, and for a minute the next connection goes
// straight to them rather than waiting on it again — an AUTO sweep would
// otherwise pay the timeout at every candidate.
func lookupServerIP(ctx context.Context, host string) ([]net.IP, error) {
	key := strings.ToLower(host)
	serverIPCache.Lock()
	c, ok := serverIPCache.m[key]
	serverIPCache.Unlock()
	if ok && time.Now().Before(c.until) {
		return c.ips, nil
	}
	ips, err := lookupServerIPUncached(ctx, host)
	if err == nil && len(ips) > 0 {
		serverIPCache.Lock()
		if len(serverIPCache.m) >= serverIPCacheMax {
			serverIPCache.m = map[string]serverIPs{}
		}
		serverIPCache.m[key] = serverIPs{ips: ips, until: time.Now().Add(serverIPCacheTTL)}
		serverIPCache.Unlock()
	}
	return ips, err
}

// serverIPCache keeps a server's addresses for a minute. Tests resolve the
// name the way a connection does, so a PING ALL of a subscription asks for
// every server in it and AUTO asks again at each sweep — the same names, over
// and over, each a DNS-over-HTTPS exchange of its own.
var serverIPCache = struct {
	sync.Mutex
	m map[string]serverIPs
}{m: map[string]serverIPs{}}

type serverIPs struct {
	ips   []net.IP
	until time.Time
}

const (
	serverIPCacheTTL = time.Minute
	serverIPCacheMax = 4096
)

func lookupServerIPUncached(ctx context.Context, host string) ([]net.IP, error) {
	// With or without leak protection. It was only with, so turning protection
	// off also sent the VPN server's own name to the provider's resolver,
	// which is not what the switch is about: it decides how the names of the
	// sites behind the tunnel are resolved, not this one.
	settingsMu.RLock()
	strict := appSettings.BootstrapStrict
	settingsMu.RUnlock()
	if !strict && !time.Now().After(bootstrapUnreachableUntil.Load().(time.Time)) {
		return serverResolver.LookupIP(ctx, "ip4", host)
	}
	server := bootstrapDNSIP()
	bctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	ips, err := lookupBootstrap(bctx, server, host)
	cancel()
	if err == nil && len(ips) > 0 {
		return ips, nil
	}
	if dnsNotFound(err) {
		// The bootstrap server answered: there is no such name. Not a reason
		// to ask the system's resolver — the provider's — the same question.
		return nil, err
	}
	if strict {
		// "Bootstrap DNS only": the name is not handed to the system's
		// resolvers, and the connection says why it did not come up.
		return nil, fmt.Errorf("the bootstrap DNS %s did not answer (%v) and the fallback to the system resolver is turned off", server, err)
	}
	bootstrapUnreachableUntil.Store(time.Now().Add(time.Minute))
	vlog("warning", "resolve %s: the bootstrap DNS %s did not answer (%v) — asking the system resolver", host, server, err)
	return serverResolver.LookupIP(ctx, "ip4", host)
}

var bootstrapUnreachableUntil atomic.Value // time.Time

// bootstrapDNSPort is 53; a variable only so a test can stand in a server.
var bootstrapDNSPort = "53"

func init() { bootstrapUnreachableUntil.Store(time.Time{}) }

// bootstrapResolver asks one DNS server, over plain DNS on port 53, from this
// process — the one the kill-switch lets through. Only for a server that does
// not answer DNS over HTTPS (see lookupBootstrap).
func bootstrapResolver(server string) *net.Resolver {
	addr := net.JoinHostPort(server, bootstrapDNSPort)
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
}

func resolveHostIntoSNI(host, sni *string) error {
	if host == nil || *host == "" {
		return nil
	}
	if net.ParseIP(*host) != nil {
		// Already an IP literal — nothing to resolve, SNI stays as-is.
		return nil
	}
	orig := *host
	key := strings.ToLower(orig)

	// Static hosts: user override comes first.
	if hosts := staticHostsSnapshot(); hosts != nil {
		if ip, ok := hosts[key]; ok && net.ParseIP(ip) != nil {
			if sni != nil && *sni == "" {
				*sni = orig
			}
			*host = ip
			return nil
		}
	}

	// Looked up by this program itself, not handed to the system's DNS
	// client. Same servers — the Go resolver reads the ones the system is
	// configured with — but the query leaves from Vair's own process, and that
	// is what the kill-switch lets through. The system's DNS client is a
	// service of its own, and while the block stands and no tunnel is up it is
	// refused, on purpose: every name it looked up used to leave the machine
	// in the clear. A reconnect under a standing block depends on this lookup
	// getting through.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := lookupServerIP(ctx, orig)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", orig, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("no IPs returned for %s", orig)
	}
	if sni != nil && *sni == "" {
		*sni = orig
	}
	*host = ips[0].String()
	return nil
}

// ─────────────────────────── URL body / name helpers ────────────

// nodeBody returns the part of a node URL before the `#` fragment — i.e.
// the connection details (uuid@host:port?params, base64 blob for vmess,
// method:password@host:port for ss, …) without the human-readable name.
// Two configs with identical bodies but different names are functionally
// the same server/configuration, which is what dedup should compare on.
//
// Scheme-agnostic: works for vless/vmess/trojan/ss/hysteria2/tuic alike,
// because the `#fragment` convention is preserved by every scheme Vair
// supports.
func nodeBody(raw string) string {
	// Use the LAST `#` since query strings can technically contain a `#`
	// when malformed, and we want everything up to the fragment marker.
	if i := strings.LastIndex(raw, "#"); i >= 0 {
		return raw[:i]
	}
	return raw
}

// setNodeName replaces the URL fragment of a node URL with the given
// (decoded) name, percent-encoding it as needed. Used by disambiguateNames
// so that copying a row puts the disambiguated name on the clipboard
// (otherwise "anycast - 3" reverts to plain "anycast" on paste).
//
// Scheme-agnostic, same caveats as nodeBody. Note: for vmess base64-JSON
// URLs the appended `#name` is honoured by the display layer (which reads
// node.Name), but the inner JSON "ps" field is not rewritten — that's fine
// for Vair's use because we never read the inner "ps" after parsing.
func setNodeName(raw, name string) string {
	encoded := url.PathEscape(name)
	if i := strings.LastIndex(raw, "#"); i >= 0 {
		return raw[:i+1] + encoded
	}
	return raw + "#" + encoded
}

// ─────────────────────────── xray config builders ───────────────
//
// The full xray config is assembled from independent pieces:
//   xrayShell           — log + inbounds (HTTP always, SOCKS if persistent) + sniffing.
//   xrayStreamSettings  — transport (ws/grpc/h2/...) + security (tls/reality).
//                         Reused by every TCP-family outbound (VLESS/VMess/Trojan).
//   xrayOutboundXxx     — protocol-specific outbound stanza.
//   xrayRoutingForProxy — routing rules for persistent (proxy/TUN) sessions,
//                         honours Russian-sites and direct-domains settings.
//   buildXrayConfigForNode — dispatcher that glues all of the above by Node.Kind.
//
// In `httpPort, socksPort`: socksPort > 0 selects "persistent" mode (both
// inbounds + routing rules). socksPort <= 0 is "test" mode (HTTP-only,
// no routing — measurePing/measureSpeed connect directly through HTTP).

// xrayShell returns the per-session config base (log + inbounds + direct +
// block + freedom). The caller appends the proxy outbound and (optionally)
// the routing section. Sniffing is enabled only in persistent mode so that
// the test path stays as minimal as possible.
func xrayShell(httpPort, socksPort int, socksUser, socksPass, httpUser, httpPass string) map[string]interface{} {
	persistent := socksPort > 0
	sniffing := map[string]interface{}{
		"enabled":      persistent,
		"destOverride": []string{"http", "tls", "quic"},
	}
	// HTTP auth: a non-empty username adds a Basic-auth account to the HTTP
	// listener (mirrors the SOCKS auth below). Empty = open, as before. Only the
	// user-facing proxy passes credentials here; the internal TUN handoff / test
	// path pass "" (no auth needed on 127.0.0.1-only internal ports).
	httpSettings := map[string]interface{}{}
	if httpUser != "" {
		httpSettings["accounts"] = []interface{}{
			map[string]interface{}{"user": httpUser, "pass": httpPass},
		}
	}
	inbounds := []interface{}{
		map[string]interface{}{
			"tag": "http", "listen": "127.0.0.1", "port": httpPort,
			"protocol": "http",
			"settings": httpSettings,
			"sniffing": sniffing,
		},
	}
	if persistent {
		// SOCKS auth: a non-empty username requires password auth on the local
		// SOCKS listener so other local apps can't use the proxy or probe the VPN
		// server; an empty username means no auth. The internal TUN handoff always
		// passes credentials, so this only affects the user-facing proxy listener.
		socksSettings := map[string]interface{}{"udp": true}
		if socksUser != "" {
			socksSettings["auth"] = "password"
			socksSettings["accounts"] = []interface{}{
				map[string]interface{}{"user": socksUser, "pass": socksPass},
			}
		} else {
			socksSettings["auth"] = "noauth"
		}
		inbounds = append(inbounds, map[string]interface{}{
			"tag": "socks", "listen": "127.0.0.1", "port": socksPort,
			"protocol": "socks",
			"settings": socksSettings,
			"sniffing": sniffing,
		})
	}
	return map[string]interface{}{
		"log":      xrayLogConfig(),
		"inbounds": inbounds,
		// Outbounds are filled in by the dispatcher: [proxy, direct, block].
		"outbounds": []interface{}{
			// placeholder for proxy — dispatcher overwrites index 0
			nil,
			// freedom's own "domainStrategy" is deprecated in xray 26; the dial's
			// sockopt is where it lives now.
			map[string]interface{}{"tag": "direct", "protocol": "freedom",
				"settings": map[string]interface{}{},
				"streamSettings": map[string]interface{}{
					"sockopt": map[string]interface{}{"domainStrategy": xrayDirectDomainStrategy()}}},
			map[string]interface{}{"tag": "block", "protocol": "blackhole", "settings": map[string]interface{}{}},
		},
	}
}

// xrayStreamSettings builds the shared streamSettings stanza of the xray
// TCP-family outbounds (VLESS, Trojan, VMess): the transport (ws, grpc, xhttp,
// mKCP, …) and the security (TLS, REALITY), for xray 26.
//
// What xray 26 changed, and is reflected here:
//   - mKCP's header and seed moved to finalmask. kcpSettings.header and .seed
//     are still parsed and then ignored, so writing them made a config that
//     starts and never connects; the old obfuscation is an explicit
//     "mkcp-legacy" udp mask now (xrayKCPFinalMask).
//   - ws's Host belongs in its own "host" field; inside "headers" it is
//     deprecated.
//   - The HTTP/2 and QUIC transports are gone. Such links run on sing-box
//     (xrayRefusal); httpSettings is still written for the one that cannot,
//     which nodeUnsupportedReason reports before xray is asked.
//   - New link parameters: grpc authority=, xhttp extra=, a finalmask (fm=),
//     ECH (ech=) and REALITY's ML-DSA-65 check (pqv=). sing-box has none of
//     them, so a link carrying one stays on xray.
func xrayStreamSettings(sp *StreamParams) map[string]interface{} {
	network := sp.network()
	security := sp.Security
	if security == "" {
		security = "none"
	}
	stream := map[string]interface{}{"network": network, "security": security}
	switch network {
	case "tcp":
		// The tcp "http" disguise: one fake HTTP/1.1 request ahead of the stream,
		// and one fake response ahead of the answer.
		if sp.HeaderType == "http" {
			req := map[string]interface{}{"path": []string{firstNonEmpty(sp.Path, "/")}}
			if hosts := splitALPN(sp.Host2); len(hosts) > 0 {
				req["headers"] = map[string]interface{}{"Host": hosts}
			}
			stream["tcpSettings"] = map[string]interface{}{
				"header": map[string]interface{}{"type": "http", "request": req},
			}
		}
	case "ws":
		ws := map[string]interface{}{"path": sp.Path}
		if sp.Host2 != "" {
			ws["host"] = sp.Host2
		}
		stream["wsSettings"] = ws
	case "grpc":
		// multi is one connection carrying many streams; gun is one per stream.
		// The server decides which it speaks, so this has to be settable rather
		// than assumed — a mismatch fails the handshake with nothing useful said.
		g := map[string]interface{}{
			"serviceName": sp.ServiceName,
			"multiMode":   strings.EqualFold(sp.Mode, "multi"),
		}
		if sp.Authority != "" {
			g["authority"] = sp.Authority
		}
		stream["grpcSettings"] = g
	case "h2":
		h2 := map[string]interface{}{"path": sp.Path}
		if hosts := splitALPN(sp.Host2); len(hosts) > 0 {
			h2["host"] = hosts
		}
		stream["httpSettings"] = h2
	case "httpupgrade":
		hu := map[string]interface{}{"path": sp.Path}
		if sp.Host2 != "" {
			hu["host"] = sp.Host2
		}
		stream["httpupgradeSettings"] = hu
	case "xhttp":
		sh := map[string]interface{}{"path": sp.Path}
		if sp.Host2 != "" {
			sh["host"] = sp.Host2
		}
		// xhttp's own mode: auto (the server decides), packet-up, stream-up,
		// stream-one. Left out entirely when unset, which is auto.
		if sp.Mode != "" {
			sh["mode"] = sp.Mode
		}
		// extra= carries the rest of xhttpSettings (padding, xmux, a separate
		// download leg…) as a JSON object, which xray merges.
		if extra := jsonObject(sp.Extra); extra != nil {
			sh["extra"] = extra
		}
		stream["xhttpSettings"] = sh
	case "kcp":
		// mKCP is UDP pretending to be something else: the header type is the
		// disguise (a "wechat-video" stream, a DTLS one) and the seed a shared
		// secret without which the far end sees noise. Both are part of the
		// address, not tuning — get either wrong and nothing connects.
		stream["kcpSettings"] = map[string]interface{}{}
		stream["finalmask"] = xrayKCPFinalMask(sp.HeaderType, sp.Seed, sp.Host2)
	}
	// A finalmask from the link is the whole description: it wins over the one
	// derived for mKCP above.
	if fm := jsonObject(sp.FinalMask); fm != nil {
		stream["finalmask"] = fm
	}
	// Fall back to the configured uTLS fingerprint (default "chrome") when the
	// config carries no fp=. Without a fingerprint xray uses Go's TLS stack,
	// which DPI can fingerprint; a chrome ClientHello is the camouflage the
	// ecosystem settled on. A config's explicit fp= still wins.
	fingerprint := sp.Fingerprint
	if fingerprint == "" {
		fingerprint = currentTLSFingerprint()
	}
	switch security {
	case "tls":
		// No "allowInsecure": xray 26 refuses to start with it set, and a
		// configuration that asks for it runs on sing-box instead (see
		// skipsCertCheck). What xray offers in its place is the pin.
		tls := map[string]interface{}{"serverName": sp.tlsServerName(), "fingerprint": fingerprint}
		if alpn := splitALPN(sp.ALPN); len(alpn) > 0 {
			tls["alpn"] = alpn
		}
		if sp.PinnedCertSHA256 != "" {
			tls["pinnedPeerCertSha256"] = sp.PinnedCertSHA256
		}
		if sp.VerifyCertName != "" {
			tls["verifyPeerCertByName"] = sp.VerifyCertName
		}
		if sp.ECH != "" {
			tls["echConfigList"] = sp.ECH
		}
		stream["tlsSettings"] = tls
	case "reality":
		r := map[string]interface{}{
			"serverName": sp.SNI, "fingerprint": fingerprint,
			"publicKey": sp.PublicKey, "shortId": sp.ShortID, "spiderX": sp.SpiderX,
		}
		if sp.Mldsa65Verify != "" {
			r["mldsa65Verify"] = sp.Mldsa65Verify
		}
		stream["realitySettings"] = r
	}
	return stream
}

// kcpLegacyHeaders maps a link's mKCP headerType to the matching mkcp-legacy
// disguise.
var kcpLegacyHeaders = map[string]string{
	"srtp":         "srtp",
	"utp":          "utp",
	"wechat-video": "wechat",
	"wechat":       "wechat",
	"dtls":         "dtls",
	"wireguard":    "wireguard",
	"dns":          "dns",
}

// xrayKCPFinalMask is the finalmask that reproduces an old-style mKCP link, as
// v2rayN writes it. Innermost first, as FinalMask orders its masks: the cipher
// (AES-128-GCM keyed by the seed, or with no seed the old default XOR), then
// the header disguise around it. For the "dns" disguise, value is the domain
// it queries — host= in the link.
func xrayKCPFinalMask(headerType, seed, host string) map[string]interface{} {
	cipher := map[string]interface{}{"type": "mkcp-legacy"}
	if seed != "" {
		cipher["settings"] = map[string]interface{}{"value": seed}
	}
	udp := []interface{}{cipher}
	if h, ok := kcpLegacyHeaders[strings.ToLower(strings.TrimSpace(headerType))]; ok {
		settings := map[string]interface{}{"header": h}
		if h == "dns" && host != "" {
			settings["value"] = host
		}
		udp = append(udp, map[string]interface{}{"type": "mkcp-legacy", "settings": settings})
	}
	return map[string]interface{}{"udp": udp}
}

// countryGeositeXray maps a bypass country to its xray geosite tag; countries
// absent here have no domain list (IP-only bypass — currently KZ).
var countryGeositeXray = map[string]string{
	"ru": "geosite:category-ru",
	"cn": "geosite:cn",
	"ir": "geosite:category-ir",
}

// xrayRoutingForProxy returns the routing block used in persistent (proxy /
// hybrid TUN) sessions. Snapshots the settings under lock so we don't race
// against settings mutations mid-build.
func xrayRoutingForProxy() map[string]interface{} {
	mode := routingMode()

	// User rules first, at a fixed priority: block → direct → proxy. Applied in
	// EVERY mode (a proxy rule forces a site through the VPN even in a bypass
	// mode; a direct rule keeps one out even in proxy_all). Entries may be
	// domains, IP/CIDR or geosite:/geoip:/full:/regexp: (see classifyRules).
	//
	// Block goes ahead of everything, the local network included: the setting
	// says it wins over every other rule, and an address on the LAN that the
	// user listed there is one they meant to block.
	blockRules, directRules, proxyRules := effectiveBlockRules(), effectiveDirectDomains(), effectiveProxyDomains()
	jsonOn, jsonRules := currentJSONRules()
	if jsonOn {
		// The JSON rules stand in for the lists; nothing of the lists is
		// applied, so nothing of them is counted either.
		blockRules, directRules, proxyRules = nil, nil, nil
	}
	// nil apps: xray has no process matching, so an app rule is not in effect
	// here even when the list is full.
	armRuleStatsProxy(blockRules, directRules, proxyRules)
	var rules []interface{}
	// The DPI-bypass sites, right after block as in the tunnel's rules: out
	// directly, from this engine's own freedom outbound, where the bypass
	// engine acts on them. This is the path for whatever reaches the local
	// proxy anyway — a program set to use it, a name past the system skip
	// list, and every one of them when the proxy kill-switch holds direct
	// connections in. Then the local network.
	afterBlock := func() {
		rules = append(rules, xrayRules(classifyRules(effectiveDPIDomains()), "direct")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "direct"},
		)
	}
	// Ahead of every list, the tunnel check, which has to ride the VPN
	// (autoProbeHost): www.gstatic.com is on the YouTube list, and a user's
	// without-VPN list may have gstatic.com.
	if r := probeXrayRule(); r != nil {
		rules = append(rules, r)
	}
	if jsonOn {
		rules = append(rules, xrayJSONRules(jsonRules)...)
		afterBlock()
	} else {
		// The three lists in the order set in Settings (rule_order.go); block,
		// the DPI sites and the local network after it, then direct, then proxy
		// unless changed.
		for _, list := range currentRuleOrder() {
			switch list {
			case ruleOrderBlock:
				rules = append(rules, xrayRules(classifyRules(blockRules), "block")...)
				afterBlock()
			case ruleOrderDirect:
				rules = append(rules, xrayRules(classifyRules(directRules), "direct")...)
			case ruleOrderProxy:
				rules = append(rules, xrayRules(classifyRules(proxyRules), "proxy")...)
			}
		}
	}

	switch mode {
	case "only_blocked":
		// Default direct; only blocked-in-RU resources go through the VPN.
		refreshBlockedRuleSets()
		refreshCustomBlocklists(blocklistURLs())
		// Mode's OWN proxy domains (the user's ProxyDomains are already emitted
		// above). checkIPHost() forces "check IP" through the tunnel exit.
		extra := append(customBlocklistDomains(), checkIPHost())
		rules = append(rules, xrayRules(classifyRules(extra), "proxy")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "domain": []string{"ext:geosite-ru-blocked.dat:ru-blocked"}, "outboundTag": "proxy"},
			map[string]interface{}{"type": "field", "ip": []string{"ext:geoip-ru-blocked.dat:ru-blocked"}, "outboundTag": "proxy"},
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
		)
	case "only_blocked_cn":
		// Default direct; only resources blocked in China (the community GFW list)
		// go through the VPN.
		refreshCnBlockedList()
		refreshCustomBlocklists(blocklistURLs())
		extra := append(gfwDomains(), customBlocklistDomains()...)
		extra = append(extra, checkIPHost())
		rules = append(rules, xrayRules(classifyRules(extra), "proxy")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
		)
	case "only_selected":
		// Whitelist mode: only the user's own lists ride the VPN (already emitted
		// above); everything else goes direct.
		refreshCustomBlocklists(blocklistURLs())
		extra := append(customBlocklistDomains(), checkIPHost())
		rules = append(rules, xrayRules(classifyRules(extra), "proxy")...)
		rules = append(rules,
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
		)
	case "bypass_countries":
		// The "through VPN (URL)" lists first, like the typed through-VPN list
		// above them: a site on one stays in the tunnel even in a bypassed
		// country's zone. They used to be shown in this mode and not applied.
		refreshCustomBlocklists(blocklistURLs())
		rules = append(rules, xrayRules(classifyRules(customBlocklistDomains()), "proxy")...)
		// Everything through the VPN except the selected countries' sites. Three
		// matchers per country: its TLD zone (domain:<cc> — the same trick
		// category-ru itself uses via tld-ru; for KZ, which has no geosite
		// category, this IS the domain-level coverage), its geosite category
		// where one exists, and its geoip ranges. The embedded .dat files cover
		// every country, so no extra data is needed on the xray side.
		var domains, ips []string
		for _, cc := range bypassCountries() {
			domains = append(domains, "domain:"+cc)
			if g, ok := countryGeositeXray[cc]; ok {
				domains = append(domains, g)
			}
			ips = append(ips, "geoip:"+cc)
		}
		if len(domains) > 0 {
			rules = append(rules, map[string]interface{}{"type": "field", "domain": domains, "outboundTag": "direct"})
		}
		if len(ips) > 0 {
			rules = append(rules, map[string]interface{}{"type": "field", "ip": ips, "outboundTag": "direct"})
		}
		rules = append(rules,
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
		)
	default: // proxy_all
		rules = append(rules,
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
		)
	}
	return map[string]interface{}{
		"domainStrategy": "IPIfNonMatch",
		"rules":          rules,
	}
}

// xrayRoutingAllProxy sends everything to the proxy outbound (private IPs direct
// as a safety net). Used for the hybrid-TUN xray child, where sing-box has
// already decided proxy-vs-direct and the child must not re-split.
func xrayRoutingAllProxy() map[string]interface{} {
	return map[string]interface{}{
		"domainStrategy": "AsIs",
		"rules": []interface{}{
			map[string]interface{}{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "direct"},
			map[string]interface{}{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
		},
	}
}

// xrayOutboundVless builds the xray outbound stanza for a VLESS node.
func xrayOutboundVless(p *VlessParams) map[string]interface{} {
	user := map[string]interface{}{"id": p.UUID, "encryption": "none"}
	if p.hasVlessEncryption() {
		// VLESS Encryption (mlkem768x25519plus.…): xray counts it as
		// encryption, so such a link connects without TLS even to a public
		// address (xrayRefusesPlaintext).
		user["encryption"] = p.Encryption
	}
	if p.Flow != "" {
		user["flow"] = p.Flow
	}
	settings := map[string]interface{}{
		"vnext": []interface{}{map[string]interface{}{
			"address": p.Host, "port": p.Port, "users": []interface{}{user},
		}},
	}
	return map[string]interface{}{
		"tag":            "proxy",
		"protocol":       "vless",
		"settings":       settings,
		"streamSettings": xrayStreamSettings(&p.StreamParams),
	}
}

// xrayOutboundTrojan builds the xray outbound stanza for a Trojan node.
// xray's trojan outbound uses `servers: [{address, port, password}]` (note:
// "servers", not "vnext" — the schema differs from VLESS/VMess).
func xrayOutboundTrojan(p *TrojanParams) map[string]interface{} {
	settings := map[string]interface{}{
		"servers": []interface{}{
			map[string]interface{}{
				"address":  p.Host,
				"port":     p.Port,
				"password": p.Password,
			},
		},
	}
	return map[string]interface{}{
		"tag":            "proxy",
		"protocol":       "trojan",
		"settings":       settings,
		"streamSettings": xrayStreamSettings(&p.StreamParams),
	}
}

// xrayOutboundVmess builds the xray outbound stanza for a VMess node.
// xray's vmess outbound uses `vnext: [{address, port, users: [{id, alterId,
// security}]}]` (similar to VLESS, with `alterId` + `security` per-user
// instead of VLESS's `encryption` + `flow`).
func xrayOutboundVmess(p *VmessParams) map[string]interface{} {
	user := map[string]interface{}{
		"id":       p.UUID,
		"alterId":  p.AlterID,
		"security": p.Scy,
	}
	settings := map[string]interface{}{
		"vnext": []interface{}{map[string]interface{}{
			"address": p.Host, "port": p.Port, "users": []interface{}{user},
		}},
	}
	// VMess has no REALITY: the parsers fold its security to tls or none and
	// read no REALITY keys, so the shared builder writes TLS or nothing.
	return map[string]interface{}{
		"tag":            "proxy",
		"protocol":       "vmess",
		"settings":       settings,
		"streamSettings": xrayStreamSettings(&p.StreamParams),
	}
}

// xrayOutboundShadowsocks builds the xray outbound stanza for a Shadowsocks
// node (covers both legacy SS ciphers and SS2022 — xray-core's
// `protocol: "shadowsocks"` handles them interchangeably as of 1.8+).
//
// Shape: `servers: [{address, port, method, password, uot: true}]`. No
// `streamSettings.security`/transport — SS is raw TCP, the cipher *is* the
// security layer. uot=true (UDP-over-TCP) lets UDP-dependent traffic (QUIC,
// DNS) tunnel through even on TCP-only paths; harmless when not needed.
//
// Plugin-bearing nodes (UnsupportedPlugin=true) reach this point only if
// the connect path forgot to fail-fast. We still emit a config (so users
// who add an external plugin runner manually can experiment), but obfs/
// v2ray-plugin/shadow-tls won't activate without their respective binaries.
func xrayOutboundShadowsocks(p *SSParams) map[string]interface{} {
	settings := map[string]interface{}{
		"servers": []interface{}{
			map[string]interface{}{
				"address":  p.Host,
				"port":     p.Port,
				"method":   p.Method,
				"password": p.Password,
				"uot":      true,
			},
		},
	}
	return map[string]interface{}{
		"tag":      "proxy",
		"protocol": "shadowsocks",
		"settings": settings,
		// Explicit naked-TCP streamSettings — xray defaults are fine, but
		// being explicit avoids surprises when global stream defaults change.
		"streamSettings": map[string]interface{}{"network": "tcp", "security": "none"},
	}
}

// firstNonEmpty is the first of vals that is not "".
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// splitALPN turns a comma-separated ALPN list ("h3,h2") into a trimmed,
// empty-filtered slice. Returns nil for an empty/blank input so callers can
// apply a protocol-appropriate default.
func splitALPN(s string) []string {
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

// buildXrayConfigForNode is the protocol-dispatching entry point. Returns
// nil if n.Kind is not an xray-handled protocol — callers should check
// engineFor(n.Kind) first to route UDP-family protocols to sing-box.
func buildXrayConfigForNode(n *Node, httpPort, socksPort int, socksUser, socksPass, httpUser, httpPass string) map[string]interface{} {
	if n == nil {
		return nil
	}
	ob := xrayOutboundForNode(n)
	if ob == nil {
		// Not an xray protocol; caller bug.
		return nil
	}
	cfg := xrayShell(httpPort, socksPort, socksUser, socksPass, httpUser, httpPass)
	outbounds := cfg["outbounds"].([]interface{})
	outbounds[0] = ob
	cfg["outbounds"] = outbounds
	if socksPort > 0 {
		cfg["routing"] = xrayRoutingForProxy()
		applyXrayProxyDNS(cfg)
	}
	return cfg
}

// xrayOutboundForNode returns the bare proxy outbound stanza for an
// xray-handled node (VLESS/VMess/Trojan/SS), tagged "proxy". Returns nil for
// non-xray protocols. Factored out of buildXrayConfigForNode so the chain
// builder can assemble several of these into one config.
func xrayOutboundForNode(n *Node) map[string]interface{} {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case KindVLESS:
		return applyXrayMux(xrayOutboundVless(n.Vless), n)
	case KindTrojan:
		return xrayOutboundTrojan(n.Trojan)
	case KindVMess:
		return applyXrayMux(xrayOutboundVmess(n.Vmess), n)
	case KindSS:
		return xrayOutboundShadowsocks(n.SS)
	case KindSOCKS, KindHTTP:
		return xrayOutboundProxy(n.Proxy)
	case KindJSON:
		return jsonOutboundFor(n.JSON, "xray")
	}
	return nil
}

// buildXrayChainConfig assembles a multi-hop ("chain") xray config. Order is
// user-meaningful: nodes[0] is the ENTRY hop (first server your machine dials),
// nodes[len-1] is the EXIT hop (the server that egresses to the internet — its
// IP is what sites see). Traffic path: you → nodes[0] → … → nodes[len-1] → net.
//
// xray wiring (this is the part that's easy to get backwards):
//   - The routing rule sends traffic to the outbound tagged "proxy" — and that
//     outbound is the one that egresses, i.e. the EXIT. So the EXIT (nodes[last])
//     gets tag "proxy".
//   - An outbound reaches ITS OWN server through streamSettings.sockopt.
//     dialerProxy. So each hop i (i>=1) dials through hop i-1: the connection to
//     hop i's server is tunnelled via the previous hop. The ENTRY (nodes[0]) has
//     no dialerProxy — your machine dials it directly.
//
// Concretely for [Czech, NL]: Czech=entry (tag hop0, no dialer), NL=exit
// (tag "proxy", dialerProxy=hop0). Routing → "proxy" (NL). NL's link to the NL
// server is dialed through Czech, and Czech is dialed directly. Net path:
// you → Czech → NL → internet; exit IP = NL.
//
// All nodes MUST be xray-family (see chainEngine). A nil/empty list or
// any non-xray node returns nil.
func buildXrayChainConfig(nodes []*Node, httpPort, socksPort int, socksUser, socksPass, httpUser, httpPass string) map[string]interface{} {
	if len(nodes) == 0 {
		return nil
	}
	if len(nodes) == 1 {
		return buildXrayConfigForNode(nodes[0], httpPort, socksPort, socksUser, socksPass, httpUser, httpPass)
	}
	cfg := xrayShell(httpPort, socksPort, socksUser, socksPass, httpUser, httpPass)
	shell := cfg["outbounds"].([]interface{})
	// shell layout: [proxy-placeholder(nil), direct, block]. Keep direct+block.
	direct, block := shell[1], shell[2]

	last := len(nodes) - 1
	// Tag each hop: the exit (routing target) is "proxy"; the others "hop{i}".
	tagFor := func(i int) string {
		if i == last {
			return "proxy"
		}
		return fmt.Sprintf("hop%d", i)
	}

	hops := make([]interface{}, 0, len(nodes))
	for i, n := range nodes {
		ob := xrayOutboundForNode(n)
		if ob == nil {
			return nil // non-xray node slipped through — caller must pre-validate
		}
		ob["tag"] = tagFor(i)
		// Every hop except the entry dials through the PREVIOUS hop.
		if i > 0 {
			ss, _ := ob["streamSettings"].(map[string]interface{})
			if ss == nil {
				ss = map[string]interface{}{}
				ob["streamSettings"] = ss
			}
			sockopt, _ := ss["sockopt"].(map[string]interface{})
			if sockopt == nil {
				sockopt = map[string]interface{}{}
				ss["sockopt"] = sockopt
			}
			sockopt["dialerProxy"] = tagFor(i - 1)
		}
		hops = append(hops, ob)
	}
	// Final outbound list: [hop0(entry), …, proxy(exit), direct, block].
	outs := make([]interface{}, 0, len(hops)+2)
	outs = append(outs, hops...)
	outs = append(outs, direct, block)
	cfg["outbounds"] = outs
	if socksPort > 0 {
		cfg["routing"] = xrayRoutingForProxy()
		applyXrayProxyDNS(cfg)
	}
	return cfg
}

// singboxChainEgress wires a multi-hop chain the way sing-box links hops:
// through "detour".
//
// Same order as everywhere else here — nodes[0] is the ENTRY your machine
// dials, nodes[last] is the EXIT whose address sites see. sing-box reads it the
// other way round from xray: an egress with "detour": X reaches its own server
// through X, so the EXIT carries the detour of the hop before it, and the ENTRY
// carries none.
//
// Returns the outbounds list and the endpoints list, because a WireGuard hop is
// an endpoint rather than an outbound — which is the whole point of doing this
// in sing-box. Nil, nil when a node has no sing-box egress.
func singboxChainEgress(nodes []*Node) ([]interface{}, []interface{}) {
	if len(nodes) < 2 {
		return nil, nil
	}
	last := len(nodes) - 1
	tagFor := func(i int) string {
		if i == last {
			return "proxy" // the routing rules already name this one
		}
		return fmt.Sprintf("hop%d", i)
	}

	var outs, eps []interface{}
	for i, n := range nodes {
		// A hop that already dials through a companion (ShadowTLS) has its
		// detour taken; it cannot also be dialled through the hop before it.
		if len(singboxCompanions(n)) > 0 {
			return nil, nil
		}
		out, ep := singboxOutboundForNode(n), singboxEndpointForNode(n)
		egress := out
		if egress == nil {
			egress = ep
		}
		if egress == nil {
			return nil, nil
		}
		egress["tag"] = tagFor(i)
		if i > 0 {
			egress["detour"] = tagFor(i - 1)
		}
		if out != nil {
			outs = append(outs, out)
		} else {
			eps = append(eps, ep)
		}
	}
	outs = append(outs, map[string]interface{}{"type": "direct", "tag": "direct"})
	return outs, eps
}

// buildSingboxChainProxyConfig is buildSingboxProxyConfig for a chain.
func buildSingboxChainProxyConfig(nodes []*Node, httpPort, socksPort int) map[string]interface{} {
	outs, eps := singboxChainEgress(nodes)
	if outs == nil {
		return nil
	}
	route := map[string]interface{}{
		"auto_detect_interface":   true,
		"default_domain_resolver": "dns-local",
		"rules":                   singboxRoutingRules(false),
	}
	applySingboxRouteMode(route)
	dns := buildDNSBlock(false, false)
	reconcileDNSRuleSets(route, dns)
	return map[string]interface{}{
		"log": map[string]interface{}{"level": singboxLogLevel(), "timestamp": true},
		"dns": dns,
		"inbounds": []interface{}{
			singboxProxyInbound("http", "http-in", httpPort, proxyHttpCreds),
			singboxProxyInbound("socks", "socks-in", socksPort, proxySocksCreds),
		},
		"outbounds": outs,
		"endpoints": eps,
		"route":     route,
	}
}

// buildSingboxChainTUNConfig is buildSingboxTUNConfig for a chain: the same TUN
// front-end, with the chain's egress in place of the single one.
func buildSingboxChainTUNConfig(nodes []*Node, ifaceName string) map[string]interface{} {
	if len(nodes) < 2 {
		return nil
	}
	cfg := buildSingboxTUNConfig(nodes[len(nodes)-1], ifaceName)
	if cfg == nil {
		return nil
	}
	outs, eps := singboxChainEgress(nodes)
	if outs == nil {
		return nil
	}
	cfg["outbounds"] = outs
	cfg["endpoints"] = eps
	return cfg
}

// chainEngine picks the engine for a chain, or returns why there isn't one.
//
// xray stays the default: its dialerProxy chain is what every existing chain
// runs on, and changing that for the sake of uniformity would be a change in
// behaviour for people who never asked for one. sing-box is used when a hop
// only it can carry — a WireGuard hop, which is an interface rather than an
// outbound and cannot be linked by an xray dialer at all.
func chainEngine(nodes []*Node) (string, string) {
	if len(nodes) < 2 {
		return "", "a chain needs at least 2 configs"
	}
	allXray, allSingbox := true, true
	for _, n := range nodes {
		if n == nil {
			return "", "unparseable config in selection"
		}
		// The node's own engine, not its kind's: a JSON outbound written for
		// sing-box, or a shadowsocks node with a plugin only sing-box runs,
		// is of a kind xray owns and cannot be dialled by an xray chain.
		if engineForNode(n) != "xray" || xrayOutboundForNode(n) == nil {
			allXray = false
		}
		if (singboxOutboundForNode(n) == nil && singboxEndpointForNode(n) == nil) || len(singboxCompanions(n)) > 0 {
			allSingbox = false // see singboxChainEgress
		}
	}
	switch {
	case allXray:
		return "xray", ""
	case allSingbox:
		return "singbox", ""
	}
	return "", "these configurations cannot be chained together — one of them is carried by an engine the others are not"
}

// nodeUnsupportedReason returns a non-empty human-readable reason when the
// node cannot be used as-is. Empty return means the node is usable. This is
// the single check point all runners (ping/speed/connect) call right after
// parseNode so the row fails fast with a clear pill-text instead of waiting
// for xray to spawn and exit on a config it can't make sense of.
//
// Currently flags:
//   - SS nodes that use an external plugin (obfs-local, v2ray-plugin,
//     shadow-tls). xray-core does not run plugin binaries, and Vair doesn't
//     bundle them. A future stage could shell out to a plugin runner if we
//     ever ship one.
func nodeUnsupportedReason(n *Node) string {
	if n == nil {
		return ""
	}
	// Plugins sing-box can run natively (v2ray-plugin / obfs) are no longer a
	// hard failure — engineForNode routes them through sing-box, provided it
	// has the cipher too (below).
	if n.Kind == KindSS && n.SS != nil && n.SS.UnsupportedPlugin && !ssPluginSupportedBySingbox(n.SS.PluginName) {
		if n.SS.PluginName != "" {
			return "ss plugin not supported: " + n.SS.PluginName
		}
		return "ss plugin not supported"
	}
	// A pin xray cannot read stops xray with a line about its own config
	// parser. Said here instead, in the words of the link.
	if pin := certPinOf(n); pin != "" && !validCertPins(pin) {
		return "pcs= is not a certificate's SHA-256: expected 64 hexadecimal characters"
	}
	if n.Kind == KindHysteria && n.Hysteria != nil && n.Hysteria.Protocol != "udp" {
		return hysteriaProtocolUnsupported
	}
	// What xray will not start goes to sing-box (engineForNode); where sing-box
	// cannot carry it either, xray would only stop with a line about its config
	// parser.
	if r := xrayRefusal(n); r != "" && singboxOutboundForNode(n) == nil {
		return r
	}
	return ""
}

// engineFor reports which backend handles a given protocol. xray covers the
// TCP-family (VLESS/VMess/Trojan/SS), sing-box owns the UDP-family
// (Hysteria2/TUIC) because xray-core's support there is patchy.
func engineFor(k NodeKind) string {
	switch k {
	case KindHysteria2, KindHysteria, KindTUIC, KindAnyTLS, KindWireGuard:
		return "singbox"
	default:
		return "xray"
	}
}

// ─────────────────────────── sing-box config ────────────────────
//
// sing-box assembly mirrors the xray side: a small set of declarative
// builders here, stitched together by config dispatchers. The hybrid TUN
// path (xray-backed protocols tunnelled through sing-box) and the future
// pure-sing-box path (Hysteria2/TUIC) share the routing-rule builder so a
// settings change behaves identically no matter which engine is active.

// processMatchRegex turns one line of the "apps without VPN" list into the
// pattern the engine matches against a process's full path. Empty for a blank
// line.
//
// It is a regex rather than sing-box's simpler process_name for one reason:
// process_name compares byte for byte, and Windows program names are not
// written the way anyone types them. Our process picker lowercases everything
// it lists, so "Discord.exe" reached the engine as "discord.exe" and matched
// nothing, for anyone, ever — measured against sing-box 1.13.16, which finds
// the process and then rejects the name on case alone. (?i) is the whole fix;
// the rest of this function is what a regex costs.
//
// A line with a separator in it is a full path and is anchored at both ends —
// that is how two programs with the same file name are told apart. A bare name
// matches the last path component only. Without an extension it also matches
// the .exe form, so "firefox" works on both platforms, which is what the field
// has always claimed.
//
// Case is ignored on Linux too, where file names are case-sensitive. This list
// is a convenience for the person typing it, not a security boundary, and one
// behaviour is easier to explain than two.
func processMatchRegex(entry string) string {
	e := strings.TrimSpace(entry)
	if e == "" {
		return ""
	}
	if strings.ContainsAny(e, `/\`) {
		// Either separator matches either, so a Windows path pasted on Linux (or
		// the reverse) still means what it says.
		var b strings.Builder
		for _, r := range e {
			if r == '/' || r == '\\' {
				b.WriteString(`[/\\]`)
				continue
			}
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
		if isAbsProcessPath(e) {
			return `(?i)^` + b.String() + `$`
		}
		// A partial path ("Program Files\App\app.exe") still has to start where a
		// path component starts, or "bin\curl.exe" would also match "sbin\curl.exe".
		return `(?i)(^|[/\\])` + b.String() + `$`
	}
	pat := `(?i)[/\\]` + regexp.QuoteMeta(e)
	if filepath.Ext(e) == "" {
		pat += `(\.exe)?`
	}
	return pat + `$`
}

// isAbsProcessPath reports whether a line names a path from the root: a leading
// separator, or a drive letter. Written by hand rather than with filepath.IsAbs
// because the list is shared between platforms — a Windows path in a list read
// on Linux is still a Windows path.
func isAbsProcessPath(e string) bool {
	if strings.HasPrefix(e, "/") || strings.HasPrefix(e, `\`) {
		return true
	}
	return len(e) >= 2 && e[1] == ':'
}

// engineCarveOut is the rule that keeps Vair's own engines off Vair's tunnel.
//
// By path, not by name. A name is not an identity: "xray.exe" is four bytes
// anyone can call their program, and the rule hands whoever matches it a route
// around the tunnel — the one thing in the configuration that must not be
// available for the asking. The paths are the binaries we spawn, and the same
// regex the "apps without VPN" list uses (processMatchRegex) anchors them
// whole and ignores case, because Windows reports a path in whatever case it
// is written on disk while ours comes from where we found it.
//
// Before the paths are registered — in unit tests, and only there, since
// registration happens at startup before anything can connect — the rule falls
// back to the names it used to carry, so a test's configuration keeps its
// shape rather than quietly losing the carve-out.
func engineCarveOut() map[string]interface{} {
	xray, singbox := engineBins()
	var patterns []string
	for _, bin := range []string{xray, singbox} {
		if p := processMatchRegex(bin); p != "" {
			patterns = append(patterns, p)
		}
	}
	if len(patterns) == 0 {
		return map[string]interface{}{
			"process_name": []string{"xray.exe", "xray", "sing-box.exe", "sing-box"},
			"outbound":     "direct",
		}
	}
	return map[string]interface{}{
		"process_path_regex": patterns,
		"outbound":           "direct",
	}
}

// discordApps are the Discord desktop clients by file name — the app and its
// two test channels. processMatchRegex adds the .exe and ignores case.
var discordApps = []string{"Discord", "DiscordPTB", "DiscordCanary"}

// discordVoiceRule sends the Discord app's voice around a full tunnel, with
// the rest of Discord, when the bypass for sites covers Discord's voice
// servers (discord.media); nil otherwise.
//
// The names alone do not carry the voice. The app opens a WebSocket to a
// discord.media server — a name, so the bypass rule takes it direct — and is
// handed an address and a port for the voice itself, which it then speaks UDP
// to by address. A full tunnel has no name for that flow and sends it where
// the routing mode says, through the VPN: the session's WebSocket out of one
// address and its voice out of another, and voice that did not work in
// TUN + DPI. With Discord chosen for the bypass, all of its voice belongs to
// the bypass, as it already does in proxy mode (a system proxy carries no UDP).
//
// Matched by program, not by address: the voice servers sit on Google Cloud
// and Cloudflare ranges shared with everything else there, and a port range
// would take any program's UDP to those ports with it. UDP above 1023 only —
// the voice and its latency probes; the app's QUIC on 443 stays with the
// routing mode and the QUIC rule. Discord in a browser is not covered: its
// voice is the browser's, and the browser carries everything else as well.
func discordVoiceRule(dpiDomains []string) map[string]interface{} {
	if !coversDiscordVoice(dpiDomains) {
		return nil
	}
	var patterns []string
	for _, a := range discordApps {
		patterns = append(patterns, processMatchRegex(a))
	}
	return map[string]interface{}{
		"network":            "udp",
		"port_range":         []string{"1024:65535"},
		"process_path_regex": patterns,
		"outbound":           "direct",
	}
}

// coversDiscordVoice reports whether a bypass domain list takes Discord's
// voice servers — discord.media or one of its names — out of the tunnel.
func coversDiscordVoice(domains []string) bool {
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		for _, p := range []string{"domain:", "full:"} {
			d = strings.TrimPrefix(d, p)
		}
		if d == "discord.media" || strings.HasSuffix(d, ".discord.media") {
			return true
		}
	}
	return false
}

// singboxRoutingRules builds the shared sing-box route.rules array. It is
// used both by the hybrid TUN config (xray-backed protocols, where sing-box
// is only the TUN front-end) and — from Stage 6 on — by the pure-sing-box
// TUN/proxy config for Hysteria2/TUIC. The rules cover, in order: traffic
// sniffing, DNS hijack, the refusal of the tunnel's own addresses, an
// engine-process carve-out, LAN bypass, user direct-apps, RU geosite/geoip
// bypass, and user direct-domains. The caller is responsible for appending
// `final` separately.
//
// tun says which of the two the rules are for: a tunnel takes everything the
// machine sends and needs the wider DNS hijack below; a local proxy listener
// only ever sees what an application handed it on purpose.
//
// Every rule set carries a carve-out to `direct` for Vair's own engine
// binaries, both of them — by the path they were started from, so that a
// program merely NAMED xray.exe does not inherit a route around the tunnel.
//
// The live engine needs it: in the hybrid path the xray child dials the real
// VPN server, and routing that back into the tunnel is the loop this program
// spent a long time chasing. But it was built as "is there an xray child", and
// that is not the only thing running: a PING or a SPEED test starts its OWN
// engine for the configuration under test, and which binary that is depends on
// the protocol — sing-box for Hysteria2, TUIC, WireGuard and plugin-carrying
// Shadowsocks, xray for the rest. So with the tunnel up, tests were measured
// through it: sing-box-based ones always, and ALL of them while connected to a
// Hysteria2 or TUIC node, where the rule set was built without the carve-out
// at all. A measurement taken through the tunnel describes the tunnel.
func singboxRoutingRules(tun bool) []interface{} {
	// The DPI-bypass sites leave directly in every mode (see
	// singboxRoutingRulesFor).
	return singboxRoutingRulesFor(tun, true)
}

// singboxRoutingRulesFor is singboxRoutingRules with the DPI-bypass rule said
// outright. dpiDirect sends the bypass sites out directly, right after the block
// rules — while the bypass for sites runs; nil sites, no rule.
//
// On in every mode now. A full tunnel used to leave them to the routing mode:
// there every "direct" connection is one sing-box makes again from the
// physical adapter, and the bypass was thought not to work on those. It does —
// what broke it was the engine capturing the tunnel's own side of the traffic,
// fixed since (the TUN addresses are kept out of its capture): in the VM a site
// sent direct out of a full tunnel got the strategy's fakes on the wire. So the
// sites the user chose for the bypass go around the VPN in TUN as in proxy, and
// everything else follows the routing mode — kill-switch included,
// since the direct connection is the engine's own and the block lets it out.
func singboxRoutingRulesFor(tun, dpiDirect bool) []interface{} {
	allowLAN := allowLANTraffic()

	mode := routingMode()
	settingsMu.RLock()
	var directApps []string
	if !appSettings.DirectAppsDisabled {
		directApps = make([]string, len(appSettings.DirectApps))
		copy(directApps, appSettings.DirectApps)
	}
	settingsMu.RUnlock()

	// The DNS hijack. In a tunnel it also has to catch what the sniffer did not
	// recognise: everything on the machine arrives here, and a query the sniffer
	// misses would fall through to the refusal below (the tunnel's own gateway is
	// where Windows points its resolver) or out to a resolver of its own choosing.
	// Port 53 as the second arm is what sing-box's own client manual does.
	//
	// Not in proxy mode. There, only what an application deliberately sent to our
	// local listener arrives, and answering it from the OS resolver — which is
	// where the proxy configs' DNS block ends — would undo the very thing that
	// application was proxying for. A service that merely happens to live on
	// port 53 keeps working too.
	// Two plain rules rather than one logical OR of the two. The engine accepts
	// the logical form — `sing-box check` passes it — and then never applies the
	// action, so nothing is hijacked at all: every query falls through to the
	// tunnel's outbound, which in hybrid TUN is a SOCKS proxy that carries only
	// TCP, and DNS times out for the whole machine. Connections by address kept
	// working, which is what made it look like a routing problem rather than a
	// DNS one.
	hijack := []interface{}{map[string]interface{}{"protocol": "dns", "action": "hijack-dns"}}
	if tun {
		hijack = append(hijack, map[string]interface{}{"port": 53, "action": "hijack-dns"})
	}
	rules := []interface{}{
		map[string]interface{}{"action": "sniff"},
	}
	rules = append(rules, hijack...)
	rules = append(rules,
		// Nothing addressed to the tunnel itself can be routed anywhere: wherever
		// it is sent, its destination is this interface, so it arrives back here.
		// Windows hands the peer address to applications as the gateway, so a
		// program that asks its router a question — NAT-PMP on 5351 is the one
		// seen in the wild — starts a loop that runs at whatever rate the machine
		// can sustain: every turn a fresh connection, a process lookup, a rule
		// pass and a UDP socket, none of it ever reaching anything. It used to be
		// the private-address rule that sent it back round.
		//
		// The addresses one at a time, not the prefix — see tunSelfAddresses.
		// After the DNS hijack, which legitimately answers on this interface.
		map[string]interface{}{
			"ip_cidr": tunSelfAddresses(),
			"action":  "reject",
		},
	)
	// Vair's engines never travel through Vair's tunnel — not the live one
	// (that is the routing loop) and not a test's (that is a measurement of the
	// tunnel rather than of the server it is testing).
	rules = append(rules, engineCarveOut())
	// The block list goes ahead of every other user choice — the local network
	// and the apps without VPN included. It used to come after them, so a
	// program on the apps list reached a blocked site anyway, while the setting
	// said block wins over everything.
	blockRules, directRules, proxyRules := effectiveBlockRules(), effectiveDirectDomains(), effectiveProxyDomains()
	jsonOn, jsonRules := currentJSONRules()
	if jsonOn {
		// The JSON rules stand in for the lists (rules_json.go).
		blockRules, directRules, proxyRules = nil, nil, nil
	}
	// Remember what went in, so "never matched" can be told apart from "edited
	// since this connection started, not loaded yet".
	armRuleStats(blockRules, directRules, proxyRules, directApps)
	// The block list, and what keeps its place right after it wherever the
	// list order puts it (rule_order.go): the DPI sites, the local network and
	// the apps without VPN.
	blockSlot := func() {
		rules = append(rules, singboxRules(classifyRules(blockRules), "", true)...)
		// DPI bypass sits right after block and ahead of everything else: these
		// names go direct, out the physical interface, where the bypass engine can
		// act on them. Block still wins over a name that is on both lists.
		if dpiDirect {
			dpiDomains := effectiveDPIDomains()
			rules = append(rules, singboxRules(classifyRules(dpiDomains), "direct", false)...)
			// In a tunnel, the Discord app's voice goes with its voice servers' names.
			if tun {
				if r := discordVoiceRule(dpiDomains); r != nil {
					rules = append(rules, r)
				}
			}
		}
		// LAN handling: when allowed (default), private IPs bypass the tunnel so
		// printers / NAS / router admin pages still work. With kill-switch +
		// BlockLAN, even those go through proxy — usually breaks them, but it's
		// a deliberate user choice.
		if allowLAN {
			rules = append(rules,
				map[string]interface{}{"ip_is_private": true, "outbound": "direct"},
			)
		}
		// User-configured apps that bypass VPN (direct connection).
		if len(directApps) > 0 {
			var appPatterns []string
			for _, a := range directApps {
				if p := processMatchRegex(a); p != "" {
					appPatterns = append(appPatterns, p)
				}
			}
			if len(appPatterns) > 0 {
				rules = append(rules, map[string]interface{}{
					"process_path_regex": appPatterns,
					"outbound":           "direct",
				})
			}
		}
	}
	// addSuffix appends a domain_suffix rule to the given outbound. Used for the
	// mode's OWN plain-domain lists (checkExit / blocklist / GFW); the user's
	// rule lists (which can also carry IP/CIDR) go through singboxRules below.
	addSuffix := func(domains []string, outbound string) {
		var suffixes []string
		for _, d := range domains {
			if d = strings.TrimSpace(d); d != "" {
				suffixes = append(suffixes, d)
			}
		}
		if len(suffixes) > 0 {
			rules = append(rules, map[string]interface{}{"domain_suffix": suffixes, "outbound": outbound})
		}
	}
	// The user rules in the order set in Settings — block (with the above),
	// direct, proxy unless changed. Applied in every mode; entries may be
	// domains, IP/CIDR or full:/regexp:/domain: prefixes (geosite:/geoip:
	// categories are xray-only and skipped here). With the JSON rules on, they
	// come first in their own order, then what follows the block list (its
	// list empty then).
	//
	// Ahead of all of them, the tunnel check: it rides the VPN whatever the
	// lists say about its name (autoProbeHost), or it measures the direct path.
	if r := probeRouteRule(); r != nil {
		rules = append(rules, r)
	}
	if jsonOn {
		rules = append(rules, singboxJSONRules(jsonRules)...)
		blockSlot()
	} else {
		for _, list := range currentRuleOrder() {
			switch list {
			case ruleOrderBlock:
				blockSlot()
			case ruleOrderDirect:
				rules = append(rules, singboxRules(classifyRules(directRules), "direct", false)...)
			case ruleOrderProxy:
				rules = append(rules, singboxRules(classifyRules(proxyRules), "proxy", false)...)
			}
		}
	}

	switch mode {
	case "only_blocked":
		// Mode's OWN "through VPN" domains → proxy (the user's ProxyDomains are
		// already emitted above), then blocked-in-RU sets → proxy. Everything else
		// falls through to route.final = "direct" (set by applySingboxRouteMode).
		// checkIPHost() forces "check IP" through the tunnel exit.
		rules = append(rules, singboxRules(classifyRules(customBlocklistDomains()), "proxy", false)...)
		addSuffix([]string{checkIPHost()}, "proxy")
		// One rule per set that is actually attached — see singboxBlockedRuleSet.
		for _, tag := range []string{"geosite-ru-blocked", "geoip-ru-blocked"} {
			if fileExists(ruRuleSetLocalPath(tag + ".srs")) {
				rules = append(rules, map[string]interface{}{"rule_set": tag, "outbound": "proxy"})
			}
		}
	case "only_blocked_cn":
		// Default direct (route.final); blocked-in-China (GFW) → proxy. Domains
		// come from the plain-text list — no rule-sets.
		refreshCnBlockedList()
		refreshCustomBlocklists(blocklistURLs())
		rules = append(rules, singboxRules(classifyRules(customBlocklistDomains()), "proxy", false)...)
		addSuffix(append(gfwDomains(), checkIPHost()), "proxy")
	case "only_selected":
		// Whitelist mode: only the user's own lists → proxy (already emitted
		// above); everything else falls through to route.final = "direct".
		refreshCustomBlocklists(blocklistURLs())
		rules = append(rules, singboxRules(classifyRules(customBlocklistDomains()), "proxy", false)...)
		addSuffix([]string{checkIPHost()}, "proxy")
	case "bypass_countries":
		// The "through VPN (URL)" lists first, as in xray: a site on one stays
		// in the tunnel even in a bypassed country's zone.
		refreshCustomBlocklists(blocklistURLs())
		rules = append(rules, singboxRules(classifyRules(customBlocklistDomains()), "proxy", false)...)
		// Each selected country's TLD zone goes direct (the same trick
		// category-ru uses via tld-ru; for KZ, which has no geosite set, this IS
		// the domain-level coverage)…
		ccs := bypassCountries()
		addSuffix(ccs, "direct")
		// …then one direct-rule per available rule set. Mirrors
		// singboxCountryRuleSets: a rule must only reference a rule_set that is
		// actually attached (missing local file → both are skipped).
		for _, cc := range ccs {
			for _, name := range []string{"geosite-" + cc, "geoip-" + cc} {
				if fileExists(ruRuleSetLocalPath(name + ".srs")) {
					rules = append(rules, map[string]interface{}{"rule_set": name, "outbound": "direct"})
				}
			}
		}
	}
	// Public IPv6 is refused here, at the end, when the user has asked for v6 to
	// stay off the machine. Last on purpose: everything above it that says
	// "direct" — the LAN, the apps without VPN, the bypassed countries — keeps
	// working over v6, because that traffic was never going through the tunnel
	// in the first place. What is refused is what WOULD have been tunnelled.
	//
	// A refusal rather than a silent drop: a browser races v4 and v6, and takes
	// hundreds of milliseconds to give up on silence but no time at all on an
	// answer. And a rule rather than a firewall block, so the engine's own
	// connection to a v6-only server is never caught by it.
	//
	// The same refusal is also the answer when the user asked for IPv6 and this
	// machine cannot deliver it. In the modes that default to DIRECT, everything
	// the rules did not claim is dialled from here — and on a link without IPv6
	// every one of those dials fails on the spot while the application, which
	// was told IPv6 works the moment the tunnel claimed ::/0, keeps retrying.
	// See ipv6reach.go: what is refused here is traffic that had nowhere to go.
	finalDirect := mode == "only_blocked" || mode == "only_blocked_cn" || mode == "only_selected"
	noRealV6 := finalDirect && ipv6Mode() != ipv6Direct && !hostHasGlobalIPv6()
	if ipv6Mode() == ipv6Blocked || noRealV6 {
		if noRealV6 && ipv6Mode() != ipv6Blocked {
			vlog("info", "ipv6: this machine has no address of its own, so v6 that would go direct is refused (applications fall back to v4)")
		}
		rules = append(rules, map[string]interface{}{"ip_version": 6, "action": "reject"})
	}
	return rules
}

// singboxCountryRuleSets returns the route.rule_set definitions for the given
// bypass countries' geosite/geoip sets (bypass_countries mode).
//
// The sets are referenced as LOCAL files (under binDir) rather than remote URLs:
// the remote form downloaded from raw.githubusercontent.com at start, which is
// blocked in Russia and made sing-box abort with a FATAL. refreshCountryRuleSets
// still tries to pull the freshest copy from upstream (best-effort, throttled);
// the embedded baselines are the fallback, so the local files are always present.
func singboxCountryRuleSets(ccs []string) []interface{} {
	refreshCountryRuleSets(ccs)
	var out []interface{}
	for _, cc := range ccs {
		for _, name := range []string{"geosite-" + cc, "geoip-" + cc} {
			path := ruRuleSetLocalPath(name + ".srs")
			// Skip a set whose local file is missing (no embedded baseline AND the
			// upstream unreachable) — a dangling local rule_set path is a sing-box
			// FATAL. The country then simply bypasses by whatever set IS present.
			if !fileExists(path) {
				continue
			}
			out = append(out, map[string]interface{}{
				"type":   "local",
				"tag":    name,
				"format": "binary",
				"path":   path,
			})
		}
	}
	return out
}

// singboxBlockedRuleSet returns the route.rule_set definitions for the RU-blocked
// sets (only_blocked mode), as local srs files with the same best-effort upstream
// refresh + embedded fallback as singboxRuRuleSet. Also kicks the custom blocklist
// refresh so its domains are fresh when singboxRoutingRules reads them.
func singboxBlockedRuleSet() []interface{} {
	refreshBlockedRuleSets()
	refreshCustomBlocklists(blocklistURLs())
	var out []interface{}
	for _, tag := range []string{"geosite-ru-blocked", "geoip-ru-blocked"} {
		// A set whose file is not there is left out, exactly as the country sets
		// are: a dangling local path is a sing-box FATAL, and a mode that cannot
		// find its list should still connect and pass everything through, not
		// refuse to start.
		path := ruRuleSetLocalPath(tag + ".srs")
		if !fileExists(path) {
			vlog("warning", "rule set %s is not on this machine — blocked-site routing runs without it", tag)
			continue
		}
		out = append(out, map[string]interface{}{
			"type": "local", "tag": tag, "format": "binary", "path": path,
		})
	}
	return out
}

// applySingboxRouteMode sets route.final and route.rule_set according to the
// active routing mode. only_blocked defaults to direct and attaches the
// ru-blocked rule-sets (matched → proxy in singboxRoutingRules); the other modes
// default to proxy, with the RU-bypass rule-sets attached for bypass_ru.
func applySingboxRouteMode(route map[string]interface{}) {
	switch routingMode() {
	case "only_blocked":
		route["final"] = "direct"
		route["rule_set"] = singboxBlockedRuleSet()
	case "only_blocked_cn", "only_selected":
		// Default direct; the domain rules already in route.rules (GFW list and/
		// or the user's own) steer traffic to the proxy. No rule-sets needed.
		route["final"] = "direct"
		delete(route, "rule_set")
	case "bypass_countries":
		route["final"] = "proxy"
		if sets := singboxCountryRuleSets(bypassCountries()); len(sets) > 0 {
			route["rule_set"] = sets
		} else {
			delete(route, "rule_set")
		}
	default: // proxy_all
		route["final"] = "proxy"
		delete(route, "rule_set")
	}
}

// parseDomainListFile reads a plain domain list (one suffix per line; #/!
// comments and a leading "0.0.0.0"/"*." ignored). Capped to keep the generated
// config sane. Empty when the file is missing/empty.
func parseDomainListFile(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		fields := strings.Fields(line) // handles "0.0.0.0 domain" hosts format
		d := strings.TrimPrefix(fields[len(fields)-1], "*.")
		if d != "" {
			out = append(out, d)
		}
		if len(out) >= 200000 {
			break
		}
	}
	return out
}

// customBlocklistDomains reads and merges every fetched "through VPN (URL)"
// source (only the currently-configured URLs, so a removed source's stale cache
// file is ignored).
func customBlocklistDomains() []string {
	var out []string
	for _, url := range blocklistURLs() {
		out = append(out, parseDomainListFile(customBlocklistPathFor(url))...)
	}
	return out
}

// gfwDomains reads the blocked-in-China (GFW) domain list ("only_blocked_cn"
// mode) — the embedded baseline or its refreshed copy under binDir.
func gfwDomains() []string { return parseDomainListFile(ruRuleSetLocalPath("gfw.txt")) }

// singboxOutboundHysteria2 builds the sing-box "hysteria2" outbound. The
// obfs block is only emitted when an obfs type is present — sing-box
// rejects an obfs object with an empty "type". ALPN defaults to ["h3"]:
// Hysteria2 rides HTTP/3, and an empty alpn lets some servers negotiate
// the wrong protocol and silently fail the handshake. tls.server_name
// prefers the explicit SNI and falls back to the (pre-resolution) host.
func singboxOutboundHysteria2(p *Hysteria2Params) map[string]interface{} {
	if p == nil {
		return nil
	}
	alpn := splitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tls := map[string]interface{}{
		"enabled":  true,
		"insecure": p.Insecure,
		"alpn":     alpn,
	}
	if sni := firstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	out := map[string]interface{}{
		"type":        "hysteria2",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"password":    p.Password,
		"tls":         tls,
	}
	if p.ObfsType != "" {
		out["obfs"] = map[string]interface{}{
			"type":     p.ObfsType,
			"password": p.ObfsPassword,
		}
	}
	// Port hopping (mport=): read from links and offered in the form for a
	// long time, and never handed to the engine until now.
	if ports := singboxServerPorts(p.Ports); len(ports) > 0 {
		out["server_ports"] = ports
	}
	return out
}

// singboxOutboundTUIC builds the sing-box "tuic" outbound. sing-box REQUIRES
// a non-empty tls.alpn for TUIC (it rejects the config otherwise), so an
// absent URL alpn= defaults to ["h3"]. congestion_control / udp_relay_mode
// are only emitted when present — passing empty strings would override
// sing-box's sensible defaults (cubic / native) with invalid values.
// tls.server_name prefers the explicit SNI, falling back to the
// (pre-resolution) host so the cert still validates after host→IP swap.
func singboxOutboundTUIC(p *TuicParams) map[string]interface{} {
	if p == nil {
		return nil
	}
	alpn := splitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tls := map[string]interface{}{
		"enabled":  true,
		"insecure": p.Insecure,
		"alpn":     alpn,
	}
	if sni := firstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	out := map[string]interface{}{
		"type":        "tuic",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"uuid":        p.UUID,
		"password":    p.Password,
		"tls":         tls,
	}
	if p.CongestionControl != "" {
		out["congestion_control"] = p.CongestionControl
	}
	if p.UDPRelayMode != "" {
		out["udp_relay_mode"] = p.UDPRelayMode
	}
	return out
}

// ssPluginSupportedBySingbox reports whether sing-box can run this SS plugin
// natively (no external binary). sing-box ships obfs-local (simple-obfs) and
// v2ray-plugin, and has ShadowTLS as an outbound of its own (shadowtls.go).
// Anything else (kcptun, restls, gost-plugin, …) still needs a runner we
// don't bundle, so it stays flagged unsupported.
func ssPluginSupportedBySingbox(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "v2ray-plugin", "obfs-local", "simple-obfs", "shadow-tls":
		return true
	}
	return false
}

// singboxPluginName maps a SIP003 plugin name to the spelling sing-box
// expects. The simple-obfs plugin is "obfs-local" in sing-box.
func singboxPluginName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "simple-obfs" {
		return "obfs-local"
	}
	return n
}

// singboxSSMethod is the sing-box spelling of a Shadowsocks cipher, or "" when
// sing-box does not implement it. sing-box runs the ciphers xray dropped (the
// stream ciphers, aes-192-gcm, none), but knows the AEAD ones only by their
// -ietf- names and none of the aead_* aliases.
func singboxSSMethod(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	switch m {
	case "chacha20-poly1305", "aead_chacha20_poly1305":
		return "chacha20-ietf-poly1305"
	case "xchacha20-poly1305", "aead_xchacha20_poly1305":
		return "xchacha20-ietf-poly1305"
	case "aead_aes_128_gcm":
		return "aes-128-gcm"
	case "aead_aes_256_gcm":
		return "aes-256-gcm"
	case "plain":
		return "none"
	case "none", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
		"chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
		"aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
		"aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
		"rc4-md5", "chacha20-ietf", "xchacha20":
		return m
	}
	return ""
}

// singboxOutboundShadowsocks builds the sing-box "shadowsocks" outbound: for a
// node with a plugin sing-box runs, and for a cipher xray no longer has.
// plugin_opts is passed through verbatim (the SIP003 "opt=val;opt2=val2"
// string sing-box also expects). nil when sing-box cannot carry the node.
func singboxOutboundShadowsocks(p *SSParams) map[string]interface{} {
	if p == nil {
		return nil
	}
	method := singboxSSMethod(p.Method)
	if method == "" {
		return nil
	}
	if p.PluginName != "" && !ssPluginSupportedBySingbox(p.PluginName) {
		return nil
	}
	out := map[string]interface{}{
		"type":        "shadowsocks",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"method":      method,
		"password":    p.Password,
	}
	// ShadowTLS is not a plugin to sing-box but an outbound of its own, which
	// this one dials through (singboxCompanions puts it in the config).
	if isShadowTLSPlugin(p.PluginName) {
		if _, ok := parseShadowTLSOpts(p.PluginOpts); !ok {
			return nil
		}
		out["detour"] = shadowTLSTag
		return out
	}
	if p.PluginName != "" {
		out["plugin"] = singboxPluginName(p.PluginName)
		if p.PluginOpts != "" {
			out["plugin_opts"] = p.PluginOpts
		}
	}
	return out
}

// singboxOutboundForNode dispatches to the per-protocol sing-box outbound
// builder. Returns nil for any kind sing-box doesn't own — callers gate on
// engineForNode.
// singboxEndpointForNode returns the top-level endpoints entry for a protocol
// that owns an interface rather than dialling out. Nil for everything else, so
// a caller can ask both questions and use whichever answers.
func singboxEndpointForNode(n *Node) map[string]interface{} {
	if n == nil || n.Kind != KindWireGuard {
		return nil
	}
	return singboxEndpointWireGuard(n.WireGuard)
}

// ── sing-box outbounds for the TCP family ────────────────────────────────────
//
// These began as the chain path only — a chain that ends in WireGuard has to be
// carried by one engine, and only sing-box carries the WireGuard hop. Since
// xray 26 they also carry what xray refuses and sing-box still runs: a link that
// turns the certificate check off (certcheck.go), VLESS and Trojan without TLS
// to a public address, the HTTP/2 and QUIC transports (plaintext.go). Everything
// else keeps running on xray, where the years of REALITY/xtls behaviour this
// program depends on already live.
//
// singboxCarriesStream decides what sing-box can carry; for anything else the
// builders return nil, and the caller keeps the node on xray or says why
// nothing runs it — a better answer than a tunnel that builds and fails.

// singboxFingerprints are the uTLS fingerprints sing-box accepts. A link's fp=
// outside the set (an xray-only "HelloChrome_120", "unsafe", "randomizednoalpn"
// — all seen in feeds) stops sing-box with "unknown uTLS fingerprint"; such a
// link gets the one from Settings instead.
var singboxFingerprints = map[string]bool{
	"chrome": true, "firefox": true, "edge": true, "safari": true, "360": true,
	"qq": true, "ios": true, "android": true, "random": true, "randomized": true,
}

// singboxCarriesStream reports whether sing-box can make the connection a link
// describes. What it has no equivalent for keeps the node on xray:
//   - xray's own transports, xhttp and mKCP (so a VLESS mKCP link without TLS
//     to a public address runs nowhere now);
//   - the tcp "http" disguise over TLS: sing-box's HTTP transport, which stands
//     in for the disguise without TLS, turns into HTTP/2 with it;
//   - QUIC without TLS, which sing-box's QUIC transport cannot be;
//   - REALITY without its public key (there is no REALITY handshake to make,
//     and what would go out instead is plain TLS to the camouflage name) or
//     with the post-quantum check (pqv=);
//   - what only xray reads from a link: a finalmask that changes what the
//     server sees, ECH, the gRPC :authority, the certificate pin and the name
//     to check it against (sing-box pins public keys, not certificates).
func singboxCarriesStream(sp *StreamParams) bool {
	if sp == nil {
		return false
	}
	network := sp.network()
	switch network {
	case "tcp", "ws", "grpc", "h2", "httpupgrade", "quic":
	default:
		return false
	}
	switch sp.Security {
	case "none", "tls":
	case "reality":
		if sp.PublicKey == "" || sp.Mldsa65Verify != "" {
			return false
		}
	default:
		return false
	}
	if network == "quic" && sp.Security != "tls" {
		return false
	}
	if network == "tcp" && sp.HeaderType != "" && sp.HeaderType != "none" {
		if sp.HeaderType != "http" || sp.Security != "none" {
			return false
		}
	}
	if sp.FinalMask != "" && !finalMaskClientOnly(sp.FinalMask) {
		return false
	}
	return sp.ECH == "" && sp.Authority == "" && sp.PinnedCertSHA256 == "" && sp.VerifyCertName == ""
}

// finalMaskClientOnly reports whether a link's finalmask (fm=) only does what
// the server never sees: fragmenting the first TCP packets, and UDP noise sent
// ahead of the real datagrams — evasion on the client's side of the wire.
// sing-box can run such a link without it and still speak to the server. A
// mask that changes what the server reads (header-custom, salamander,
// mkcp-legacy, …) keeps the node on xray.
func finalMaskClientOnly(fm string) bool {
	m := jsonObject(fm)
	if m == nil {
		return false
	}
	allowed := map[string]string{"tcp": "fragment", "udp": "noise"}
	for k, v := range m {
		want, ok := allowed[k]
		if !ok {
			return false // quicParams, or something newer
		}
		list, ok := v.([]interface{})
		if !ok {
			return false
		}
		for _, item := range list {
			mask, ok := item.(map[string]interface{})
			if !ok {
				return false
			}
			if t, _ := mask["type"].(string); !strings.EqualFold(t, want) {
				return false
			}
		}
	}
	return true
}

// fragmentsTLSHello reports whether a finalmask splits the TLS ClientHello.
func fragmentsTLSHello(fm string) bool {
	list, _ := jsonObject(fm)["tcp"].([]interface{})
	for _, item := range list {
		mask, _ := item.(map[string]interface{})
		if t, _ := mask["type"].(string); !strings.EqualFold(t, "fragment") {
			continue
		}
		settings, _ := mask["settings"].(map[string]interface{})
		if p, _ := settings["packets"].(string); strings.EqualFold(p, "tlshello") {
			return true
		}
	}
	return false
}

// singboxTLS builds the tls block shared by the TCP-family outbounds; nil for
// a stream without TLS. host is the server's address, the last name to
// present when the link gives none.
func singboxTLS(sp *StreamParams, host string) map[string]interface{} {
	if sp.Security != "tls" && sp.Security != "reality" {
		return nil
	}
	tls := map[string]interface{}{"enabled": true}
	if s := firstNonEmpty(sp.tlsServerName(), host); s != "" {
		tls["server_name"] = s
	}
	if sp.AllowInsecure && sp.Security == "tls" {
		tls["insecure"] = true
	}
	// WebSocket and HTTPUpgrade must not negotiate h2: an alpn=h2,http/1.1 from
	// the link lets the server pick h2, and the upgrade then dies with EOF.
	// Without an alpn sing-box asks for http/1.1 itself, as xray does.
	if n := sp.network(); n != "ws" && n != "httpupgrade" {
		if a := splitALPN(sp.ALPN); len(a) > 0 {
			tls["alpn"] = a
		}
	}
	// A fingerprint means uTLS: the ClientHello is shaped like a browser's. That
	// is the whole point of these configurations, so it is not optional here —
	// and REALITY without uTLS is refused by sing-box and by the servers.
	// Without a usable fp= of its own, the one in Settings — as on xray. Not
	// over QUIC, whose handshake is QUIC's own: sing-box refuses to dial with
	// uTLS there ("unsupported usage for uTLS"), after a config check that
	// passes.
	if sp.network() != "quic" {
		fp := strings.ToLower(strings.TrimSpace(sp.Fingerprint))
		if !singboxFingerprints[fp] {
			fp = currentTLSFingerprint()
		}
		tls["utls"] = map[string]interface{}{"enabled": true, "fingerprint": fp}
	}
	// A link whose finalmask fragments the ClientHello asks for exactly what
	// sing-box's own "fragment" does (finalMaskClientOnly let it through).
	if sp.Security == "tls" && fragmentsTLSHello(sp.FinalMask) {
		tls["fragment"] = true
	}
	if sp.Security == "reality" {
		reality := map[string]interface{}{"enabled": true, "public_key": sp.PublicKey}
		if sp.ShortID != "" {
			reality["short_id"] = sp.ShortID
		}
		tls["reality"] = reality
	}
	return tls
}

// singboxTransport maps the link's transport to sing-box's transport block:
// nil for plain TCP, which sing-box expresses by having no transport at all.
// Only for a stream singboxCarriesStream accepts.
func singboxTransport(sp *StreamParams) map[string]interface{} {
	switch sp.network() {
	case "tcp":
		if sp.HeaderType == "http" {
			// xray's tcp "http" disguise: one fake HTTP/1.1 request ahead of the
			// stream, one fake "200" response ahead of the answer. sing-box's
			// HTTP transport without TLS writes and reads exactly that (GET, as
			// xray's default request).
			t := map[string]interface{}{"type": "http", "method": "GET", "path": firstNonEmpty(sp.Path, "/")}
			if hosts := splitALPN(sp.Host2); len(hosts) > 0 {
				t["host"] = hosts
			}
			return t
		}
		return nil
	case "ws":
		t := map[string]interface{}{"type": "ws"}
		path, ed := splitEarlyData(sp.Path)
		if path != "" {
			t["path"] = path
		}
		if ed > 0 {
			// xray reads "?ed=N" off the path and sends the first N bytes in the
			// Sec-WebSocket-Protocol header; sing-box needs it said explicitly,
			// and would otherwise send "?ed=2048" to the server as the path.
			t["max_early_data"] = ed
			t["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		if sp.Host2 != "" {
			t["headers"] = map[string]interface{}{"Host": sp.Host2}
		}
		return t
	case "grpc":
		t := map[string]interface{}{"type": "grpc"}
		if sp.ServiceName != "" {
			t["service_name"] = sp.ServiceName
		}
		return t
	case "h2":
		t := map[string]interface{}{"type": "http"}
		if sp.Path != "" {
			t["path"] = sp.Path
		}
		if hosts := splitALPN(sp.Host2); len(hosts) > 0 {
			t["host"] = hosts
		}
		return t
	case "httpupgrade":
		t := map[string]interface{}{"type": "httpupgrade"}
		if sp.Path != "" {
			t["path"] = sp.Path
		}
		if sp.Host2 != "" {
			t["host"] = sp.Host2
		}
		return t
	case "quic":
		return map[string]interface{}{"type": "quic"}
	}
	return nil
}

// splitEarlyData takes the "ed=N" early-data size off a WebSocket path
// ("/?ed=2048" → "/", 2048). Other query parameters stay in the path.
func splitEarlyData(path string) (string, int) {
	i := strings.IndexByte(path, '?')
	if i < 0 {
		return path, 0
	}
	q, err := url.ParseQuery(path[i+1:])
	if err != nil {
		return path, 0
	}
	ed, err := strconv.Atoi(q.Get("ed"))
	if err != nil || ed <= 0 {
		return path, 0
	}
	q.Del("ed")
	base := path[:i]
	if rest := q.Encode(); rest != "" {
		base += "?" + rest
	}
	return base, ed
}

// singboxVlessFlow is the sing-box spelling of a VLESS flow, ok=false for one
// sing-box has not got. xtls-rprx-vision-udp443 is vision with UDP/443 let
// through, which xray reads and sing-box does not; the legacy XTLS flows
// (xtls-rprx-direct, -origin, -splice) exist nowhere any more.
func singboxVlessFlow(flow string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(flow)) {
	case "":
		return "", true
	case "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		return "xtls-rprx-vision", true
	}
	return "", false
}

func singboxOutboundVless(p *VlessParams) map[string]interface{} {
	// VLESS Encryption is xray's alone.
	if p == nil || p.hasVlessEncryption() || !singboxCarriesStream(&p.StreamParams) {
		return nil
	}
	flow, ok := singboxVlessFlow(p.Flow)
	if !ok {
		return nil
	}
	out := map[string]interface{}{
		"type":        "vless",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"uuid":        p.UUID,
	}
	if flow != "" {
		out["flow"] = flow
	}
	if tls := singboxTLS(&p.StreamParams, p.Host); tls != nil {
		out["tls"] = tls
	}
	if tr := singboxTransport(&p.StreamParams); tr != nil {
		out["transport"] = tr
	}
	return out
}

// singboxOutboundTrojan: a Trojan link's security is TLS unless it says
// otherwise (parseTrojan), and one that says "none" is plaintext Trojan — what
// xray refuses to a public address and sing-box is here to carry.
func singboxOutboundTrojan(p *TrojanParams) map[string]interface{} {
	if p == nil || !singboxCarriesStream(&p.StreamParams) {
		return nil
	}
	out := map[string]interface{}{
		"type":        "trojan",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"password":    p.Password,
	}
	if tls := singboxTLS(&p.StreamParams, p.Host); tls != nil {
		out["tls"] = tls
	}
	if tr := singboxTransport(&p.StreamParams); tr != nil {
		out["transport"] = tr
	}
	return out
}

func singboxOutboundVmess(p *VmessParams) map[string]interface{} {
	if p == nil || !singboxCarriesStream(&p.StreamParams) {
		return nil
	}
	out := map[string]interface{}{
		"type":        "vmess",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"uuid":        p.UUID,
		"alter_id":    p.AlterID,
	}
	if p.Scy != "" {
		out["security"] = p.Scy
	}
	if tls := singboxTLS(&p.StreamParams, p.Host); tls != nil {
		out["tls"] = tls
	}
	if tr := singboxTransport(&p.StreamParams); tr != nil {
		out["transport"] = tr
	}
	return out
}

func singboxOutboundForNode(n *Node) map[string]interface{} {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case KindHysteria2:
		return singboxOutboundHysteria2(n.Hysteria2)
	case KindTUIC:
		return singboxOutboundTUIC(n.TUIC)
	case KindAnyTLS:
		return singboxOutboundAnyTLS(n.AnyTLS)
	case KindHysteria:
		return singboxOutboundHysteria(n.Hysteria)
	case KindSS:
		return singboxOutboundShadowsocks(n.SS)
	case KindVLESS:
		return singboxOutboundVless(n.Vless)
	case KindTrojan:
		return singboxOutboundTrojan(n.Trojan)
	case KindVMess:
		return singboxOutboundVmess(n.Vmess)
	case KindSOCKS, KindHTTP:
		return singboxOutboundProxy(n.Proxy, "proxy")
	case KindJSON:
		return jsonOutboundFor(n.JSON, "singbox")
	}
	return nil
}

// engineForNode is the node-aware companion to engineFor. Besides the
// protocol-family split, what xray will not start runs on sing-box when
// sing-box can carry it (xrayRefusal: a Shadowsocks plugin or cipher xray has
// not got, the HTTP/2 and QUIC transports, VLESS and Trojan without TLS to a
// public address), and so does a configuration that turns the certificate
// check off.
func engineForNode(n *Node) string {
	if n == nil {
		return "xray"
	}
	if xrayRefusal(n) != "" && singboxOutboundForNode(n) != nil {
		return "singbox"
	}
	// A configuration that turns the certificate check off runs on sing-box,
	// which still allows it: xray 26 refuses to start with allowInsecure, so on
	// xray it could not connect at all. When sing-box cannot carry it (an
	// xray-only transport), it stays on xray with the certificate checked.
	if skipsCertCheck(n) && singboxOutboundForNode(n) != nil {
		return "singbox"
	}
	if n.Kind == KindJSON && n.JSON != nil {
		return n.JSON.Engine // the engine the outbound was written for
	}
	return engineFor(n.Kind)
}

// singboxEgress is the outbounds list: the protocol's own outbound when it has
// one, and always a direct outbound for the traffic routing sends around the
// tunnel.
func singboxEgress(out map[string]interface{}) []interface{} {
	list := []interface{}{}
	if out != nil {
		list = append(list, out)
	}
	return append(list, map[string]interface{}{"type": "direct", "tag": "direct"})
}

// singboxEndpoints is the endpoints list, omitted entirely when the protocol
// does not use one.
//
// Nil rather than an empty slice on purpose: an "endpoints": [] in the document
// is a key the config validator in the privileged helper would have to accept
// for every configuration rather than only for the ones that need it.
func singboxEndpoints(ep map[string]interface{}) []interface{} {
	if ep == nil {
		return nil
	}
	return []interface{}{ep}
}

// buildSingboxTestConfig builds a minimal sing-box config for ping/speed
// probing: one HTTP inbound on httpPort, one proxy outbound for the node,
// plus a direct outbound, no routing. This is the sing-box analogue of the
// xray "test" config (buildXrayConfigForNode with socksPort = -1). Returns
// nil for protocols sing-box doesn't own — callers gate on engineFor.
func buildSingboxTestConfig(n *Node, httpPort int) map[string]interface{} {
	if n == nil {
		return nil
	}
	out, ep := singboxOutboundForNode(n), singboxEndpointForNode(n)
	if out == nil && ep == nil {
		return nil
	}
	return map[string]interface{}{
		"log": map[string]interface{}{"level": singboxLogLevel(), "timestamp": true},
		"inbounds": []interface{}{
			map[string]interface{}{
				"type":        "http",
				"tag":         "http-in",
				"listen":      "127.0.0.1",
				"listen_port": httpPort,
			},
		},
		"outbounds": append(singboxEgress(out), singboxCompanions(n)...),
		"endpoints": singboxEndpoints(ep),
	}
}

// buildSingboxProxyConfig builds the sing-box config for a persistent local
// proxy session (system-proxy mode) of a UDP-family node. HTTP + SOCKS
// inbounds on 127.0.0.1 (apps / system proxy point here, via the byte
// counter), the protocol outbound plus a direct outbound, and the shared
// routing rules (which keep Vair's own engines out of the tunnel, live or
// under test). A minimal legacy DNS block (the
// same one hybrid TUN uses with leak-protection off) plus a matching
// default_domain_resolver keeps sing-box 1.13 from rejecting the config for
// a missing resolver. Returns nil if sing-box can't build an outbound for n.
// singboxProxyInbound builds one user-facing sing-box proxy inbound (http or
// socks) on 127.0.0.1, adding Basic/username auth when creds() returns a
// non-empty user. Shared by the Hysteria2/TUIC proxy path so its auth matches
// the xray path and the LAN share.
func singboxProxyInbound(typ, tag string, port int, creds func() (string, string)) map[string]interface{} {
	in := map[string]interface{}{
		"type": typ, "tag": tag,
		"listen": "127.0.0.1", "listen_port": port,
	}
	if u, p := creds(); u != "" {
		in["users"] = singboxInboundUsers(u, p)
	}
	return in
}

func buildSingboxProxyConfig(n *Node, httpPort, socksPort int) map[string]interface{} {
	if n == nil {
		return nil
	}
	out, ep := singboxOutboundForNode(n), singboxEndpointForNode(n)
	if out == nil && ep == nil {
		return nil
	}

	route := map[string]interface{}{
		"auto_detect_interface":   true,
		"default_domain_resolver": "dns-local",
		"rules":                   singboxRoutingRules(false),
	}
	applySingboxRouteMode(route)
	dns := buildDNSBlock(false, false)
	reconcileDNSRuleSets(route, dns)

	return map[string]interface{}{
		"log": map[string]interface{}{"level": singboxLogLevel(), "timestamp": true},
		"dns": dns,
		"inbounds": []interface{}{
			singboxProxyInbound("http", "http-in", httpPort, proxyHttpCreds),
			singboxProxyInbound("socks", "socks-in", socksPort, proxySocksCreds),
		},
		"outbounds": append(singboxEgress(out), singboxCompanions(n)...),
		"endpoints": singboxEndpoints(ep),
		"route":     route,
	}
}

// buildSingboxTUNConfig builds the pure-sing-box TUN config for a UDP-family
// node (Hysteria2/TUIC). It is the single-process analogue of
// buildHybridTUNConfig: instead of a socks outbound dialling an xray child,
// the protocol outbound dials the VPN server directly. No xray carve-out in
// the routing rules (there is no xray process — sing-box's own outbound
// bypasses TUN via auto_detect_interface). DNS, the TUN inbound, leak
// protection and RU/direct bypass behave exactly as in hybrid TUN so the
// kill-switch / split-tunnel behaviour is identical regardless of protocol.
//
// Trade-off: there is no local SOCKS hop here, so the byte counter cannot be
// inserted — session/lifetime traffic stats are unavailable for Hysteria2/
// TUIC TUN sessions (surfaced in the UI). Returns nil if sing-box can't
// build an outbound for n.
func buildSingboxTUNConfig(n *Node, ifaceName string) map[string]interface{} {
	if n == nil {
		return nil
	}
	out, ep := singboxOutboundForNode(n), singboxEndpointForNode(n)
	if out == nil && ep == nil {
		return nil
	}
	leakProtect := dnsLeakProtectionEnabled()
	useFakeIP := fakeIPEnabled()

	tunAddrs := []string{tunAddress4}
	if tunTakesIPv6() { // see buildHybridTUNConfig
		tunAddrs = append(tunAddrs, ipv6TunAddress)
	}
	tun := map[string]interface{}{
		"type":           "tun",
		"tag":            "tun-in",
		"interface_name": ifaceName,
		"address":        tunAddrs,
		"mtu":            currentMTU(),
		"auto_route":     true,
		"strict_route":   leakProtect, // leak protection's DNS filter (see buildHybridTUNConfig)
		"stack":          tunStack(),
	}

	// See buildHybridTUNConfig: what the engine dials itself is resolved by
	// Direct DNS.
	defaultResolver := "dns-local"
	if leakProtect {
		defaultResolver = "dns-direct"
	}
	route := map[string]interface{}{
		"auto_detect_interface":   true,
		"default_domain_resolver": domainResolverBlock(defaultResolver),
		// No find_process: it is not what makes the carve-out below work. A rule
		// that names a process asks for the lookup itself; this option asks for
		// it on every connection whether a rule needs the answer or not, and its
		// only other use is putting a program name in the log. Upstream leaves
		// it off for the same reason.
		//
		// How much this actually saves, measured on a live tunnel rather than
		// assumed: 186 process lookups in 20 seconds with it off. The carve-out
		// rule asks for nearly all of them by itself. What is saved is the
		// traffic that never reaches that rule — hijacked DNS, and the packets
		// refused at the tunnel's own addresses — so this is a smaller win than
		// it looks, and worth having only because it costs nothing.
		"rules": singboxRoutingRules(true),
	}
	applySingboxRouteMode(route)
	dns := buildDNSBlock(leakProtect, useFakeIP)
	reconcileDNSRuleSets(route, dns)

	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"level": singboxLogLevel(), "timestamp": true},
		"dns":       dns,
		"inbounds":  append([]interface{}{tun}, lanProxyInbounds()...),
		"outbounds": append(singboxEgress(out), singboxCompanions(n)...),
		"endpoints": singboxEndpoints(ep),
		"route":     route,
	}
	adaptTUNConfig(cfg) // see the hybrid builder
	return cfg
}
