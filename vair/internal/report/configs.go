package report

import (
	"encoding/json"
	"regexp"
	"strings"
)

// The engines' last configs — what Vair actually handed sing-box and xray —
// for the diagnostics report. A config is where a "connected but nothing
// works" is decided: the TUN inbound, the routes, the DNS servers and rules.
// It is also where the keys to the user's servers are, so it is rewritten
// before it goes in:
//
//   - an outbound (or endpoint) keeps only what keepOutbound lists — its kind,
//     tag, server and port, the transport's and TLS's kind — and every other
//     value becomes ‹hidden›: an allowlist, because a new protocol brings new
//     names for its secrets and a blocklist would miss them;
//   - everywhere else, values under the names of credentials (secretSetting
//     and secretConfigKeys) are hidden, and so is any string that looks like a
//     UUID or a 32-byte key, whatever it is called;
//   - a DNS server's path other than the standard one is hidden: a private
//     DNS service puts the account in it.
//
// Addresses, server names and sites are then masked like everything else.

// reportConfigMax bounds one config in the report.
const reportConfigMax = 2 << 20

// keepSpec says what of an object stays: true keeps a value as it is, a
// nested keepSpec applies to an object (or to each object of an array).
type keepSpec map[string]any

var keepOutbound = keepSpec{
	// sing-box
	"type": true, "tag": true, "server": true, "server_port": true, "server_ports": true, "hop_interval": true,
	"detour": true, "network": true, "flow": true, "method": true, "packet_encoding": true, "version": true,
	"domain_strategy": true, "domain_resolver": true, "bind_interface": true, "routing_mark": true,
	"connect_timeout": true, "tcp_fast_open": true, "udp_fragment": true, "mtu": true, "system": true,
	"outbounds": true, "default": true, "url": true, "interval": true, "tolerance": true,
	"interrupt_exist_connections": true, "congestion_control": true, "up_mbps": true, "down_mbps": true,
	"multiplex": keepSpec{"enabled": true, "protocol": true, "padding": true, "max_connections": true, "min_streams": true, "max_streams": true},
	"tls": keepSpec{
		"enabled": true, "server_name": true, "insecure": true, "alpn": true, "min_version": true, "max_version": true,
		"utls": keepSpec{"enabled": true, "fingerprint": true}, "reality": keepSpec{"enabled": true},
		"ech": keepSpec{"enabled": true},
	},
	"transport": keepSpec{"type": true},
	"peers":     keepSpec{"address": true, "port": true},
	// xray
	"protocol": true,
	"settings": keepSpec{
		"address": true, "port": true, "flow": true, "encryption": true, "method": true, "domainStrategy": true, "network": true,
		"firewall":  keepSpec{"action": true, "delay": true},
		"multiplex": keepSpec{"maxInnerConns": true, "xudpMaxInnerConns": true, "xudpProxyUDP443": true},
	},
	"streamSettings": keepSpec{
		"network": true, "security": true,
		"realitySettings": keepSpec{"fingerprint": true, "serverName": true},
		"tlsSettings":     keepSpec{"fingerprint": true, "serverName": true, "allowInsecure": true, "alpn": true},
		"sockopt":         keepSpec{"domainStrategy": true, "mark": true, "interface": true, "dialerProxy": true, "tcpFastOpen": true},
	},
	"proxySettings": keepSpec{"tag": true},
}

// secretConfigKeys are credentials' names that secretSetting's
// underscore-separated words miss: camelCase and one-word names.
var secretConfigKeys = map[string]bool{
	"uuid": true, "id": true, "psk": true, "auth": true, "auth_str": true, "obfs": true, "secret": true,
	"publickey": true, "privatekey": true, "shortid": true, "short_id": true, "spiderx": true, "pinnedpeercertificatechainsha256": true,
	"certificate": true, "certificates": true, "seed": true, "reserved": true, "accounts": true,
}

var (
	reUUID     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reKeyBytes = regexp.MustCompile(`^[A-Za-z0-9+/_-]{42,44}={0,2}$`)
)

const hidden = "‹hidden›"

// redactConfig rewrites one engine config as described above.
func redactConfig(raw []byte) (any, error) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	top, ok := doc.(map[string]any)
	if !ok {
		return redactValue("", doc), nil
	}
	for k, v := range top {
		switch k {
		case "outbounds", "endpoints":
			top[k] = applyKeep(v, keepOutbound)
		case "dns":
			top[k] = redactDNS(redactValue(k, v))
		default:
			top[k] = redactValue(k, v)
		}
	}
	return top, nil
}

// applyKeep keeps what spec lists and hides the rest.
func applyKeep(v any, spec keepSpec) any {
	switch x := v.(type) {
	case []any:
		for i := range x {
			x[i] = applyKeep(x[i], spec)
		}
		return x
	case map[string]any:
		for k, val := range x {
			switch s := spec[k].(type) {
			case bool:
				x[k] = redactValue(k, val)
			case keepSpec:
				x[k] = applyKeep(val, s)
			default:
				if !emptyValue(val) {
					x[k] = hidden
				}
			}
		}
		return x
	default:
		return redactValue("", v)
	}
}

// redactValue hides credentials by name and by shape, at any depth.
func redactValue(key string, v any) any {
	if key != "" && (secretSetting.MatchString(key) || secretConfigKeys[strings.ToLower(key)]) {
		if emptyValue(v) {
			return v
		}
		return hidden
	}
	if siteList.MatchString(key) {
		return hideWords(key, v)
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			x[k] = redactValue(k, val)
		}
		return x
	case []any:
		for i := range x {
			x[i] = redactValue("", x[i])
		}
		return x
	case string:
		if reUUID.MatchString(x) || reKeyBytes.MatchString(x) {
			return hidden
		}
		return x
	}
	return v
}

// siteList matches the names of the lists of sites, in the settings and in both
// engines' rules.
var siteList = regexp.MustCompile(`(?:^|_)(?:domains?|sites)(?:_keyword|_regex)?$`)

// hideWords hides the entries of a list of sites that name one without being a
// host name: a word to look for, a regular expression. Host names are masked
// with the rest of the text; an ending ("ru") and a category stay.
func hideWords(key string, v any) any {
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	part := strings.HasSuffix(key, "_keyword") || strings.HasSuffix(key, "_regex")
	for i, e := range list {
		w, _ := e.(string)
		if w != "" && (part || !strings.ContainsAny(w, ".:") && !topLevel[strings.ToLower(w)]) {
			list[i] = hidden
		}
	}
	if ok {
		return list
	}
	return list[0]
}

// redactDNS hides the paths of DNS-over-HTTPS servers but the standard one.
func redactDNS(v any) any {
	dns, ok := v.(map[string]any)
	if !ok {
		return v
	}
	servers, _ := dns["servers"].([]any)
	for _, s := range servers {
		m, ok := s.(map[string]any)
		if !ok {
			continue
		}
		if p, ok := m["path"].(string); ok && p != "" && p != "/dns-query" {
			m["path"] = hidden
		}
	}
	return dns
}

func emptyValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// reportConfig is one engine's last config, rewritten.
func reportConfig(c EngineConfig) map[string]any {
	if len(c.JSON) > reportConfigMax {
		return map[string]any{"left out": "larger than the report takes"}
	}
	doc, err := redactConfig(c.JSON)
	if err != nil {
		return map[string]any{"unreadable": err.Error()}
	}
	return map[string]any{"written": c.At.Format("2006-01-02 15:04:05"), "config": doc}
}
