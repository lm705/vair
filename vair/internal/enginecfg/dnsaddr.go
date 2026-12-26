package enginecfg

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// The DNS servers as the settings write them: an address ("9.9.9.9",
// "2620:fe::fe", "192.168.1.5:5353", "[2620:fe::fe]:53"), or one with the way it
// is asked ("https://1.1.1.1/dns-query", "tls://dns.google").

// DNSServer is such a value taken apart.
type DNSServer struct {
	Type string // udp, tcp, tls, https, h3 or quic, as sing-box names them
	Host string // an address without brackets, or a name
	Port int    // 0 for the type's own
	Path string // https and h3 only
}

// dnsPorts are the ports each type has when none is written.
var dnsPorts = map[string]int{"udp": 53, "tcp": 53, "tls": 853, "quic": 853, "https": 443, "h3": 443}

// ParseDNSServer reads one. ok is false for what no engine could ask: an
// unknown scheme, no host, a port that is not one.
func ParseDNSServer(v string) (d DNSServer, ok bool) {
	v = strings.TrimSpace(v)
	if a, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil { // the one form with bare colons
		return DNSServer{Type: "udp", Host: a.String()}, true
	}
	if !strings.Contains(v, "://") {
		v = "udp://" + v
	}
	u, err := url.Parse(v)
	if err != nil {
		return DNSServer{}, false
	}
	d.Type, d.Host = strings.ToLower(u.Scheme), u.Hostname()
	def, known := dnsPorts[d.Type]
	if !known || d.Host == "" || strings.ContainsAny(d.Host, " \t") {
		return DNSServer{}, false
	}
	// Digits and dots, or something with a colon, that is not an address is one
	// with a mistake in it, not a name: 999.1.1.1 was asked for as a name, and no
	// site opened.
	if net.ParseIP(d.Host) == nil && (strings.Trim(d.Host, "0123456789.") == "" || strings.Contains(d.Host, ":")) {
		return DNSServer{}, false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return DNSServer{}, false
		}
		if n != def {
			d.Port = n
		}
	}
	if d.Type == "https" || d.Type == "h3" {
		if d.Path = u.EscapedPath(); d.Path == "" || d.Path == "/" {
			d.Path = "/dns-query"
		}
	}
	return d, true
}

// byAddress reports whether the server is written by its address, so that
// nothing has to be looked up first.
func (d DNSServer) byAddress() bool { return net.ParseIP(d.Host) != nil }

// Addr is host:port, with the type's port when none was written.
func (d DNSServer) Addr() string {
	port := d.Port
	if port == 0 {
		port = dnsPorts[d.Type]
	}
	return net.JoinHostPort(d.Host, strconv.Itoa(port))
}

// URL is a DoH server's address: https://host:port/path.
func (d DNSServer) URL() string { return "https://" + d.Addr() + d.Path }

// singbox is the server as sing-box takes it.
func (d DNSServer) singbox(tag string) map[string]interface{} {
	m := map[string]interface{}{"tag": tag, "type": d.Type, "server": d.Host}
	if d.Port != 0 {
		m["server_port"] = d.Port
	}
	if d.Path != "" {
		m["path"] = d.Path
	}
	return m
}

// PublicIPv6 reports whether host is an IPv6 address outside this computer and
// its local network. With IPv6 blocked nothing is sent to one: a DNS server the
// program asks past the tunnel is no exception.
func PublicIPv6(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is6() && !a.Is4In6() && !a.IsPrivate() && !a.IsLoopback() &&
		!a.IsLinkLocalUnicast() && !a.IsMulticast() && !a.IsUnspecified()
}

// overBlockedIPv6 reports whether a server asked past the tunnel is out of reach
// under the IPv6 setting, and says so in the log; slot is whose server it is and
// def the one asked instead.
func overBlockedIPv6(slot, host, ipv6, def string) bool {
	if ipv6 != IPv6Blocked || !PublicIPv6(host) {
		return false
	}
	Logf("warning", "DNS: the %s server %s has an IPv6 address and IPv6 is blocked — using %s", slot, host, def)
	return true
}

// DirectDNS is the server a Direct DNS setting names: asked in plain DNS or over
// DoH, and by its address — a name would need a resolver of its own first, and
// sing-box refuses to start on it. Anything else falls back to the default, and
// the log says so, rather than the connection failing to come up. So does an
// IPv6 address while ipv6, the IPv6 setting, is IPv6Blocked.
func DirectDNS(setting, ipv6 string) DNSServer {
	if d, ok := ParseDNSServer(setting); ok && d.byAddress() && (d.Type == "udp" || d.Type == "https") {
		if overBlockedIPv6("direct", d.Host, ipv6, DefaultDirectDNS) {
			return DNSServer{Type: "udp", Host: DefaultDirectDNS}
		}
		return d
	}
	if strings.TrimSpace(setting) != "" {
		Logf("warning", "DNS: the direct server %q is not an IP address or an https URL with one — using %s", setting, DefaultDirectDNS)
	}
	return DNSServer{Type: "udp", Host: DefaultDirectDNS}
}

// PlainDNSAddress is the IP address a DNS setting names, out of a URL if one was
// written; what is not an address falls back to def, and the log says which
// setting was ignored. So does an IPv6 address while ipv6 is IPv6Blocked.
func PlainDNSAddress(slot, v, def, ipv6 string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	if d, ok := ParseDNSServer(v); ok && d.byAddress() {
		if overBlockedIPv6(slot, d.Host, ipv6, def) {
			return def
		}
		return d.Host
	}
	Logf("warning", "DNS: the %s server %q is not an IP address — using %s", slot, v, def)
	return def
}

// remoteDNSServer is the server the names behind the tunnel are asked of,
// through the tunnel. A name will do here: the engine has a resolver for it.
func (o *Options) remoteDNSServer() map[string]interface{} {
	d, ok := ParseDNSServer(o.RemoteDNS)
	if !ok {
		if strings.TrimSpace(o.RemoteDNS) != "" {
			Logf("warning", "DNS: the remote server %q cannot be read — using %s", o.RemoteDNS, DefaultRemoteDNS)
		}
		d, _ = ParseDNSServer(DefaultRemoteDNS)
	}
	m := d.singbox("dns-remote")
	m["detour"] = "proxy"
	return m
}
