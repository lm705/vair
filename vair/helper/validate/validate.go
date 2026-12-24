// Package validate checks a sing-box configuration before a process running as
// root is asked to execute it.
//
// It exists because of what the helper's security boundary actually is: any
// process running as the user who installed the helper can reach its socket.
// That makes them authenticated, not trusted — a compromised browser extension,
// a malicious dependency in some unrelated project, anything running as that
// user, can send a start_tun. If the helper ran whatever arrived, "member of
// the user's group" would silently mean "root".
//
// So this is a WHITELIST, and it rejects by default. A config that a future
// version of the app legitimately needs will be rejected until this file learns
// about it, and that is the correct direction to fail in. And what runs is what
// was checked: Config returns the document to run, written again from the parts
// it looked at.
//
// What it does NOT do, stated plainly rather than implied: it does not
// understand sing-box semantics, and it does not stop a caller who is allowed to
// start a tunnel from routing traffic somewhere unpleasant. It stops the config
// from being a lever on the root process itself — writing files, opening
// privileged ports, reading paths outside the two directories the helper owns.
package validate

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Options are the limits the caller imposes: the helper passes the directories
// it owns.
type Options struct {
	// AllowedPathPrefixes are the directories any path in the config may point
	// into, after cleaning. Empty means no path is allowed anywhere.
	AllowedPathPrefixes []string
	// MinListenPort is the lowest port a non-TUN inbound may bind. Root can
	// bind anything; a config that asks it to listen on 80 or 443 is not a
	// tunnel configuration.
	MinListenPort int
	// Windows judges the configuration as one the Windows helper service will
	// run: Windows paths, and the adapter names the Windows app generates.
	// Set by the caller, never inferred from the machine — the tests of both
	// shapes run everywhere.
	Windows bool
}

// DefaultMinListenPort keeps inbounds out of the privileged range.
const DefaultMinListenPort = 1024

// ifaceName is the interface names the helper will create. Fixed, short and
// unmistakable: an arbitrary name lets a caller collide with an existing
// interface and have root reconfigure it.
var ifaceName = regexp.MustCompile(`^vair[0-9]{0,2}$`)

// ifaceNameWindows is the Windows shape: "vair-" and a number. The number
// changes every session there, so a fresh connect never collides with an
// adapter a crash left behind; the helper sweeps vair-* adapters itself.
var ifaceNameWindows = regexp.MustCompile(`^vair-[0-9]{1,5}$`)

// The keys allowed in the objects whose every field is known: what the app
// writes there, and nothing else. An object not listed here (an outbound, a
// routing rule) may carry whatever sing-box knows, because a user can bring an
// outbound of their own; checkValues looks through those for what reaches past
// the network.
var (
	// "experimental" is deliberately absent. It is where sing-box keeps its HTTP
	// control API and the cache file — a control surface and a file write, both
	// of which would be running as root. So are "services", "ntp" and the
	// certificate blocks.
	topLevel = set("log", "dns", "inbounds", "outbounds", "endpoints", "route")
	// Not "output": an arbitrary file write as root — the single most direct
	// escalation available in an otherwise innocuous block.
	logKeys = set("level", "timestamp", "disabled")
	dnsKeys = set("servers", "rules", "final", "strategy", "independent_cache",
		"disable_cache", "disable_expire", "cache_capacity", "reverse_mapping", "client_subnet")
	tunKeys = set("type", "tag", "interface_name", "address", "mtu", "auto_route",
		"strict_route", "auto_redirect", "stack", "route_exclude_address")
	// The LAN-sharing listeners. No "tls": its certificates can be fetched and
	// kept in a directory of the config's choosing. No "set_system_proxy": the
	// system proxy is the app's to set, and it would be root's here.
	listenerKeys = set("type", "tag", "listen", "listen_port", "users")
	routeKeys    = set("rules", "rule_set", "final", "auto_detect_interface",
		"default_domain_resolver", "find_process")
	ruleSetKeys = set("type", "tag", "format", "path")
	// No "system" and "name": those make an interface of the operating system's,
	// under any name. No "listen_port": it would be root's to bind.
	wireguardKeys = set("type", "tag", "address", "private_key", "peers", "mtu",
		"detour", "inet4_bind_address", "inet6_bind_address")
)

// outboundTypes are the ways out the app builds, and the ones a user's own JSON
// outbound may be (internal/link, singboxJSONTypes). Not "tor", which runs a
// program with arguments the configuration gives.
var outboundTypes = set("direct", "socks", "http", "shadowsocks", "shadowtls",
	"vmess", "vless", "trojan", "anytls", "hysteria", "hysteria2", "tuic", "naive", "ssh")

// dnsServerTypes are the resolvers the app builds. Not "resolved" and
// "tailscale", which work with services of the system, nor "dhcp".
var dnsServerTypes = set("local", "hosts", "fakeip", "udp", "tcp", "tls", "quic", "https", "h3")

// endpointTypes is what may appear in the endpoints list — protocols that own
// an interface rather than dialling out.
//
// One entry, and it should stay short. sing-box's other endpoint type is
// Tailscale, which authenticates, keeps state on disk and can expose an SSH
// server — none of which an unprivileged caller should be able to ask a root
// service for.
var endpointTypes = set("wireguard")

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// Config checks raw and returns the configuration to run: the same document,
// written again from what was checked. The caller must run what it gets back
// and not raw. sing-box reads JSON its own way — a key in any letter case, the
// last of two equal keys — and a document it understands differently from this
// package is a document nobody checked.
func Config(raw []byte, opt Options) ([]byte, error) {
	if opt.MinListenPort == 0 {
		opt.MinListenPort = DefaultMinListenPort
	}
	doc, err := decode(raw)
	if err != nil {
		return nil, err
	}
	if err := checkDocument(doc, opt); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

func checkDocument(doc object, opt Options) error {
	if err := onlyKeys("the configuration", doc, topLevel); err != nil {
		return err
	}
	log, err := child(doc, "log")
	if err != nil {
		return err
	}
	if err := onlyKeys("log", log, logKeys); err != nil {
		return err
	}
	if err := checkInbounds(doc, opt); err != nil {
		return err
	}
	if err := each(doc, "outbounds", func(where string, o object) error {
		return checkType(where, o, outboundTypes)
	}); err != nil {
		return err
	}
	if err := each(doc, "endpoints", func(where string, o object) error {
		if err := checkType(where, o, endpointTypes); err != nil {
			return err
		}
		return onlyKeys(where, o, wireguardKeys)
	}); err != nil {
		return err
	}
	if err := checkDNS(doc); err != nil {
		return err
	}
	if err := checkRoute(doc); err != nil {
		return err
	}
	return checkValues(doc, "", place{}, opt)
}

func checkDNS(doc object) error {
	dns, err := child(doc, "dns")
	if err != nil {
		return err
	}
	if err := onlyKeys("dns", dns, dnsKeys); err != nil {
		return err
	}
	return each(dns, "servers", func(where string, o object) error {
		return checkType("dns."+where, o, dnsServerTypes)
	})
}

func checkRoute(doc object) error {
	route, err := child(doc, "route")
	if err != nil {
		return err
	}
	if err := onlyKeys("route", route, routeKeys); err != nil {
		return err
	}
	return each(route, "rule_set", func(where string, o object) error {
		// Files the helper holds; a remote set would have root fetch it.
		if err := checkType("route."+where, o, set("local")); err != nil {
			return err
		}
		return onlyKeys("route."+where, o, ruleSetKeys)
	})
}

func checkInbounds(doc object, opt Options) error {
	tunCount := 0
	err := each(doc, "inbounds", func(where string, in object) error {
		switch typ, _ := in["type"].(string); typ {
		case "tun":
			tunCount++
			if err := onlyKeys(where, in, tunKeys); err != nil {
				return err
			}
			name, _ := in["interface_name"].(string)
			if opt.Windows {
				if !ifaceNameWindows.MatchString(name) {
					return fmt.Errorf("%s: interface_name %q is not one of ours (want vair-1234)", where, name)
				}
				return nil
			}
			if !ifaceName.MatchString(name) {
				return fmt.Errorf("%s: interface_name %q is not one of ours (want vair, vair0, vair12…)", where, name)
			}
			return nil
		case "mixed", "socks", "http":
			// The LAN-sharing inbounds. What they carry is the caller's
			// business, what they bind is ours.
			if err := onlyKeys(where, in, listenerKeys); err != nil {
				return err
			}
			port, ok := portField(in, "listen_port")
			if !ok {
				return fmt.Errorf("%s (%s): listen_port is required", where, typ)
			}
			if port < opt.MinListenPort {
				return fmt.Errorf("%s (%s): listen_port %d is below %d — root must not bind a privileged port", where, typ, port, opt.MinListenPort)
			}
			return nil
		default:
			return fmt.Errorf("%s: unsupported type %q", where, typ)
		}
	})
	if err != nil {
		return err
	}
	if tunCount != 1 {
		return fmt.Errorf("expected exactly one tun inbound, found %d", tunCount)
	}
	return nil
}

func portField(o object, key string) (int, bool) {
	n, ok := o[key].(json.Number)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(n.String(), 10, 16)
	return int(v), err == nil
}

// checkType refuses an object whose type is not among allowed; one without a
// type too, since sing-box may have a default for it.
func checkType(where string, o object, allowed map[string]bool) error {
	t, _ := o["type"].(string)
	if !allowed[t] {
		return fmt.Errorf("%s: unsupported type %q", where, t)
	}
	return nil
}

func onlyKeys(where string, o object, allowed map[string]bool) error {
	for k := range o {
		if !allowed[k] {
			return fmt.Errorf("%s: %q is not allowed", where, k)
		}
	}
	return nil
}

// child is the object under key; nil when there is none.
func child(o object, key string) (object, error) {
	switch v := o[key].(type) {
	case nil:
		return nil, nil
	case object:
		return v, nil
	default:
		return nil, fmt.Errorf("%s is not an object", key)
	}
}

// each calls check for every object of the list under key. sing-box also takes
// a single object where a list of one is meant; the app never writes that, and
// it is refused.
func each(o object, key string, check func(where string, o object) error) error {
	switch v := o[key].(type) {
	case nil:
		return nil
	case []interface{}:
		for i, e := range v {
			where := fmt.Sprintf("%s[%d]", key, i)
			m, ok := e.(object)
			if !ok {
				return fmt.Errorf("%s is not an object", where)
			}
			if err := check(where, m); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("%s is not a list", key)
	}
}

// place is where in the document checkValues is, as far as the meaning of a
// bare "path" goes.
type place struct {
	section string // the list the object is in: "outbounds", "servers"…
	urlPath bool   // "path" is a part of a URL in this object
}

var sections = set("inbounds", "outbounds", "endpoints", "servers", "rules", "rule_set")

// checkValues walks the whole document for what reaches past the network: a
// file, a directory, a network namespace. The whole document rather than the
// places we expect: an outbound may be the user's own JSON, and the next
// sing-box release brings fields this package has never heard of. A whitelist
// that only looks where it remembers to look is not one.
//
// Anything ending in "_path" is a file wherever it appears — certificate_path,
// private_key_path. A bare "path" is one too, except in the three places where
// it is the path of a URL: a DNS-over-HTTPS server, a transport and an HTTP
// proxy.
func checkValues(node interface{}, key string, at place, opt Options) error {
	switch v := node.(type) {
	case object:
		in := place{section: at.section}
		typ, _ := v["type"].(string)
		switch {
		case at.section == "servers":
			in.urlPath = typ == "https" || typ == "h3"
		case at.section == "outbounds":
			in.urlPath = typ == "http" || key == "transport"
		}
		for k, c := range v {
			if nameMaps[k] {
				continue // names and plain strings, no fields (decode)
			}
			next := in
			if sections[k] {
				next = place{section: k}
			}
			if err := checkValues(c, k, next, opt); err != nil {
				return err
			}
		}
	case []interface{}:
		for _, c := range v {
			if err := checkValues(c, key, at, opt); err != nil {
				return err
			}
		}
	case nil:
	default:
		s, _ := v.(string)
		switch {
		case strings.HasSuffix(key, "_path"), key == "path" && !at.urlPath:
			return checkPath(key, s, opt)
		case strings.HasSuffix(key, "_directory"), key == "netns":
			return fmt.Errorf("%s is not allowed", key)
		case key == "plugin_opts":
			return checkPluginOpts(s)
		}
	}
	return nil
}

// checkPluginOpts refuses the one option of the built-in Shadowsocks plugins
// that names a file: v2ray-plugin's cert=. The options are "a;b=c" with a
// backslash before a character taken as it is; the backslashes are dropped
// before the split, which can only find more options than there are.
func checkPluginOpts(opts string) error {
	for _, o := range strings.Split(strings.ReplaceAll(opts, `\`, ""), ";") {
		if name, _, _ := strings.Cut(o, "="); strings.EqualFold(strings.TrimSpace(name), "cert") {
			return fmt.Errorf("plugin_opts: cert is not allowed: it names a file")
		}
	}
	return nil
}

// checkPath uses slash semantics from "path", not "path/filepath".
//
// The configs being validated are always Linux ones, whatever machine this runs
// on, and filepath would answer questions about the HOST — on Windows
// "/etc/shadow" is not even an absolute path, so a check written with filepath
// passes or fails for reasons that have nothing to do with the config. The
// developer machine here is Windows, so this is the difference between a test
// that means something and one that does not.
//
// The comparison is deliberately lexical: no stat, no symlink resolution. That
// is sound only because the allowed directories are not writable by the user
// who can talk to the helper — /usr/lib/vair belongs to the package manager and
// /run/vair is created by systemd as root with mode 0750. A user who cannot
// create a symlink inside them cannot use one to escape them. If an allowed
// prefix is ever added that the user CAN write to, this has to grow real
// symlink resolution, and the reason it did not need it disappears.
func checkPath(key, p string, opt Options) error {
	if p == "" {
		return fmt.Errorf("%s is empty", key)
	}
	if opt.Windows {
		return checkWindowsPath(key, p, opt)
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%s %q must be an absolute path", key, p)
	}
	clean := path.Clean(p)
	for _, prefix := range opt.AllowedPathPrefixes {
		prefix = path.Clean(prefix)
		// The trailing separator matters: a plain string prefix would accept
		// /usr/lib/vair-evil for an allowed /usr/lib/vair.
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return nil
		}
	}
	return fmt.Errorf("%s %q is outside the allowed directories %v", key, p, opt.AllowedPathPrefixes)
}
