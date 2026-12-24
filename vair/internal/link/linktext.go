package link

import (
	"net"
	"net/url"
	"strings"
	"unicode/utf8"
)

// Taking a share link apart as text, before its protocol is looked at: where
// the #name starts, where the server's address is, what the query says. One
// rule for every protocol, because half of these links are not valid URLs —
// a password with a "#" in it, a name with a stray "%", a plugin with raw
// ";" — and each parser guessing on its own used to disagree with the rename
// and the edit form about the very same link.

// rawUserinfo are the schemes whose password is met unescaped, "#", "?" and
// "@" included. In every other link the first "#" starts the name.
var rawUserinfo = map[string]bool{
	"trojan": true, "ss": true, "socks": true, "socks5": true, "http": true, "https": true,
}

// fragmentStart is the index of the "#" the name follows, or -1.
//
// A name may have a "#" of its own ("DE #1"), so it is not the last one; a
// password may too, so it is not always the first. It is the first with a
// server's address in front of it.
func fragmentStart(raw string) int {
	first := strings.IndexByte(raw, '#')
	scheme, _, ok := strings.Cut(raw, "://")
	if first < 0 || !ok || !rawUserinfo[strings.ToLower(scheme)] {
		return first
	}
	start := len(scheme) + len("://")
	if start > first {
		return first
	}
	if scheme == "ss" && !strings.ContainsAny(raw[start:first], ":@") {
		return first // all base64: nothing in it can be a password's "#"
	}
	withUser := -1
	for h := first; ; {
		body := raw[start:h]
		if _, server, _, ok := splitAuthority(body); ok && server != "" {
			return h
		}
		if withUser < 0 && strings.Contains(body, "@") {
			withUser = h
		}
		next := strings.IndexByte(raw[h+1:], '#')
		if next < 0 {
			break
		}
		h += 1 + next
	}
	if withUser >= 0 {
		return withUser // a server without a port
	}
	if user, _, _, ok := splitAuthority(raw[start:]); ok && user != "" {
		return -1 // no name: the "#" is the password's
	}
	return first
}

// splitAuthority splits "userinfo@host:port[/path][?query]" at the "@" that
// has a host and a port after it. ok is false when there is no such place, and
// the caller falls back on what its protocol allows.
func splitAuthority(body string) (userinfo, server, query string, ok bool) {
	at := -1
	for {
		rest := body[at+1:]
		server = rest
		if end := strings.IndexAny(rest, "/?"); end >= 0 {
			server = rest[:end]
		}
		if isHostPort(server) {
			if at >= 0 {
				userinfo = body[:at]
			}
			_, query, _ = strings.Cut(rest, "?")
			return userinfo, server, query, true
		}
		next := strings.IndexByte(rest, '@')
		if next < 0 {
			return "", "", "", false
		}
		at += 1 + next
	}
}

// isHostPort reports whether s is exactly a host and a port.
func isHostPort(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || port == "" || len(port) > 5 || strings.ContainsAny(host, "@# ") {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	return true
}

// SplitFragment splits a link into what connects and its decoded name. Every
// parser starts with it, so that nothing in a name — a bad percent escape, a
// "?" — can fail the link.
func SplitFragment(raw string) (base, name string) {
	i := fragmentStart(raw)
	if i < 0 {
		return raw, ""
	}
	return raw[:i], decodeName(raw[i+1:])
}

// NodeBody is a link without its name: the server and how to connect to it.
// Two links with one body are the same configuration under two names.
func NodeBody(raw string) string {
	if i := fragmentStart(raw); i >= 0 {
		return raw[:i]
	}
	return raw
}

// SetNodeName gives a link another name. In a vmess link the name inside its
// JSON stays as it was: the one after "#" wins when it is read.
func SetNodeName(raw, name string) string {
	return NodeBody(raw) + "#" + escapeName(name)
}

// BrokenName is what a config that did not parse is called in the table:
// the name it carries, when its link has one, and the start of the link when
// not. A JSON config the checks refused is a long run of base64 otherwise.
func BrokenName(raw string) string {
	if _, name := SplitFragment(raw); strings.TrimSpace(name) != "" {
		return name
	}
	return CutText(raw, 40)
}

// CutText is the start of a text, at most n bytes of it, never a part of a
// character.
func CutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// withName is a link just written, with its name if it has one.
func withName(base, name string) string {
	if name == "" {
		return base
	}
	return base + "#" + escapeName(name)
}

// escapeName writes a name so that every reader gets the same one: a "+" is
// escaped too, because some read it as a space.
func escapeName(name string) string {
	return strings.ReplaceAll(url.PathEscape(name), "+", "%2B")
}

// decodeName reads a name. "+" is a space in a name that has no other sign of
// one: PHP panels write "My+server"; where spaces are written as spaces or
// %20, a plus is a plus.
func decodeName(s string) string {
	return unescape(s, !strings.Contains(s, " ") && !strings.Contains(s, "%20"))
}

// unescape decodes the percent escapes that are escapes and leaves the rest of
// the text as it is, where net/url refuses the whole string for one bad "%".
func unescape(s string, plusIsSpace bool) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
		case s[i] == '+' && plusIsSpace:
			b.WriteByte(' ')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}

// parseQuery reads a link's query. net/url drops a parameter with a ";" or a
// bad escape in it without a word — a Shadowsocks plugin, a path — and the
// configuration then fails for no visible reason. Here it keeps its value.
func parseQuery(query string) url.Values {
	q := url.Values{}
	for _, kv := range strings.Split(query, "&") {
		if kv == "" {
			continue
		}
		k, v, _ := strings.Cut(kv, "=")
		k = unescape(k, true)
		q[k] = append(q[k], unescape(v, true))
	}
	return q
}
