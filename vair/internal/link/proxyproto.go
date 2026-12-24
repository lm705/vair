package link

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// A plain SOCKS5 or HTTP proxy as a configuration.
//
// Not a tunnel and not pretending to be one: no encryption of its own, no
// obfuscation, nothing that resists inspection. What it is good for is the case
// the rest of this program cannot cover — a proxy somebody hands you as a host,
// a port and a password, on a corporate network or from a provider that sells
// nothing else. Both engines have spoken these two protocols all along; only the
// share link, the form and the type pill were missing.
//
// The link format is the one every client in this family uses:
//
//	socks://user:pass@host:port#name
//	socks5://host:port#name
//	http://user:pass@host:port#name
//	socks://BASE64(user:pass)@host:port#name   (a spelling some panels emit)
//
// The base64 form is why this cannot lean on url.Parse alone: the userinfo is
// not percent-encoded, and a password with a "/" or an "@" in it — which is
// most generated ones — makes the whole URL invalid.

// ProxyParams is a SOCKS/HTTP proxy node.
type ProxyParams struct {
	Raw      string
	Kind     NodeKind // KindSOCKS or KindHTTP
	Host     string
	Port     int
	Name     string
	User     string
	Password string
	// TLS wraps the connection to the PROXY, which the http scheme calls https
	// and socks calls nothing at all. Rare, but it is the difference between
	// credentials on the wire and credentials not on the wire.
	TLS bool
	SNI string
	// AllowInsecure skips the certificate check on that wrapper.
	AllowInsecure bool
}

// parseProxyLink reads socks://, socks5://, http:// and https:// links.
func parseProxyLink(raw string) (*ProxyParams, error) {
	raw = strings.TrimSpace(raw)
	p := &ProxyParams{Raw: raw}

	scheme := ""
	for _, s := range []string{"socks5://", "socks://", "https://", "http://"} {
		if strings.HasPrefix(raw, s) {
			scheme = s
			break
		}
	}
	if scheme == "" {
		return nil, fmt.Errorf("not a proxy link")
	}
	base, name := SplitFragment(raw)
	p.Name = name
	body := base[len(scheme):]
	switch scheme {
	case "https://":
		p.Kind, p.TLS = KindHTTP, true
	case "http://":
		p.Kind = KindHTTP
	default:
		p.Kind = KindSOCKS
	}

	userinfo, server, query, ok := splitAuthority(body)
	if !ok {
		body, query, _ = strings.Cut(body, "?")
		server = body
		if i := strings.LastIndex(body, "@"); i >= 0 {
			userinfo, server = body[:i], body[i+1:]
		}
	}
	p.User, p.Password = splitProxyCreds(userinfo)
	server = strings.TrimSuffix(server, "/")
	host, portStr, err := net.SplitHostPort(server)
	if err != nil {
		return nil, fmt.Errorf("expected host:port, got %q", server)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("bad port %q", portStr)
	}
	p.Host, p.Port = strings.Trim(host, "[]"), port
	if p.Host == "" {
		return nil, fmt.Errorf("no host")
	}

	q := parseQuery(query)
	p.SNI = q.Get("sni")
	p.TLS = p.TLS || q.Get("security") == "tls" || truthyFlag(q.Get("tls"))
	p.AllowInsecure = truthyFlag(q.Get("allowInsecure"))
	return p, nil
}

// splitProxyCreds reads the userinfo, which arrives in two spellings: plain
// "user:pass", percent-encoded or not, and base64 of the same. A "+" is a plus:
// in this part of a link it never stands for a space.
func splitProxyCreds(userinfo string) (user, pass string) {
	if u, p, ok := strings.Cut(userinfo, ":"); ok {
		return unescape(u, false), unescape(p, false)
	}
	userinfo = unescape(userinfo, false) // the ":" itself may be escaped
	if !strings.Contains(userinfo, ":") {
		// No colon: either a lone username, or base64 hiding one.
		if dec, err := base64.StdEncoding.DecodeString(padB64(userinfo)); err == nil && strings.Contains(string(dec), ":") {
			userinfo = string(dec)
		} else if dec, err := base64.RawURLEncoding.DecodeString(userinfo); err == nil && strings.Contains(string(dec), ":") {
			userinfo = string(dec)
		}
	}
	user, pass, _ = strings.Cut(userinfo, ":")
	return user, pass
}

// padB64 restores the padding standard base64 needs and share links often drop.
func padB64(s string) string {
	if n := len(s) % 4; n != 0 {
		s += strings.Repeat("=", 4-n)
	}
	return s
}

// serializeProxy is the inverse: form → link.
func serializeProxy(f ConfigForm) (string, error) {
	scheme := "socks"
	if f.Protocol == "http" {
		scheme = "http"
	}
	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("://")
	if f.UUID != "" || f.Password != "" {
		// UUID carries the username here: the form has one identity field per
		// protocol and this one calls it a user name.
		if f.Password != "" {
			b.WriteString(url.UserPassword(f.UUID, f.Password).String())
		} else {
			b.WriteString(url.User(f.UUID).String())
		}
		b.WriteString("@")
	}
	b.WriteString(HostPort(f.Address, f.Port))
	q := url.Values{}
	if f.Security == "tls" {
		q.Set("security", "tls")
	}
	setNonEmpty(q, "sni", f.SNI)
	if f.AllowInsecure {
		q.Set("allowInsecure", "1")
	}
	applyExtra(q, f.Extra)
	if enc := q.Encode(); enc != "" {
		b.WriteString("?")
		b.WriteString(enc)
	}
	return withName(b.String(), f.Name), nil
}
