package link

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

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
