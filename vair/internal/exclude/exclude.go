// Package exclude has the rules that hide servers of a tab: from its table, from
// AUTO and from the tests. The desktop and the phone keep them in one form.
package exclude

import (
	"slices"
	"strings"

	"vair/internal/link"
)

// The columns a rule can look at.
const (
	Name      = "name"
	Type      = "type"
	Host      = "host"
	Transport = "transport"
	Security  = "security"
)

// Split takes a rule apart. It is "column:value"; without a column of ours before
// the first colon the whole of it is a part of a name, as the rules were at first.
// A value may have colons of its own.
func Split(rule string) (column, value string) {
	if col, val, ok := strings.Cut(rule, ":"); ok {
		col = strings.ToLower(col)
		if slices.Contains([]string{Name, Type, Host, Transport, Security}, col) {
			return col, val
		}
	}
	return Name, rule
}

// typeOf is the protocol as the user sees it: Shadowsocks 2022 is one of its own,
// told by the cipher. chipProto() in the interface does the same.
func typeOf(kind, security string) string {
	if kind == "ss" && strings.HasPrefix(security, "2022-blake3-") {
		return "ss2022"
	}
	return kind
}

// Hides says whether one of the rules is about a server, in letters of any case:
// Name and Host by a part of the text, Type, Transport and Security by the whole
// value. Those three are short codes that contain one another ("ss" is in "vless"
// and "vmess", "http" in "httpupgrade"), and hiding Shadowsocks hid VLESS and
// VMess with it.
//
// kind is the protocol's own name in the program ("vless", "ss", …).
func Hides(name, kind, host, network, security string, rules []string) bool {
	if len(rules) == 0 {
		return false
	}
	name, host, network = strings.ToLower(name), strings.ToLower(host), link.ShownNetwork(network)
	kind, security = strings.ToLower(typeOf(kind, security)), strings.ToLower(security)
	for _, r := range rules {
		column, value := Split(r)
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		hides := false
		switch column {
		case Type:
			hides = kind == value
		case Transport:
			hides = network == value
		case Security:
			hides = security == value
		case Host:
			hides = strings.Contains(host, value)
		default:
			hides = strings.Contains(name, value)
		}
		if hides {
			return true
		}
	}
	return false
}
