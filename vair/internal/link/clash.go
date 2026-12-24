package link

import (
	"encoding/base64"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Clash / mihomo subscriptions.
//
// A Clash subscription is a YAML document whose "proxies:" list describes each
// server as a mapping — no share link anywhere in it, so every line was dropped
// and the tab came up empty. Each entry is turned into the share link that
// describes the same connection, through the same serializers the edit form
// uses (ConfigForm → FormToURL): from there it is an ordinary configuration —
// the table, dedup, the form, the engine choice and the configs written for
// the engines all treat it like one that came as a link. The groups, rules and
// DNS of the document describe a Clash client's own routing and are not read.
//
// A type nothing here runs (ssr, snell, mieru, TUIC v4, AmneziaWG, …)
// or an entry that does not make a configuration is skipped, and the log says
// how many of which.
//
// Field names follow mihomo's documentation (wiki.metacubex.one).

// clashProxiesRe finds a top-level "proxies:" key.
var clashProxiesRe = regexp.MustCompile(`(?m)^proxies\s*:`)

// clashHeadRe finds a top-level key a Clash document starts with: the proxy
// list itself, or the client settings that usually come first.
var clashHeadRe = regexp.MustCompile(`(?m)^(proxies|proxy-groups|proxy-providers|rules|port|socks-port|mixed-port|allow-lan|bind-address|mode|log-level|ipv6|external-controller|dns|tun|profile|sniffer)\s*:`)

// LooksLikeClashHead reports whether the start of a file is a Clash
// document's: a .yaml/.yml file, or one that opens with Clash's keys and has
// no share link in it. A list of links is read a line at a time; this one is
// read whole.
func LooksLikeClashHead(head []byte, path string) bool {
	if p := strings.ToLower(path); strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml") {
		return true
	}
	if !clashHeadRe.Match(head) {
		return false
	}
	// A Clash document has URLs in it (DNS servers, rule providers), but never
	// a line that is a share link.
	for _, l := range strings.Split(string(head), "\n") {
		if LooksLikeNodeURL(strings.TrimSpace(l)) {
			return false
		}
	}
	return true
}

// ClashConfigsInText turns a Clash document into share links. ok is false when
// the text is not one, and the caller reads it as lines; a Clash document with
// nothing usable in it gives ok with no links.
func ClashConfigsInText(text string) (links []string, ok bool) {
	t := strings.TrimPrefix(text, string(rune(0xFEFF)))
	// A list of links is the common case and is looked at for a long time on a
	// large paste: the substring test is what it pays.
	if !strings.Contains(t, "proxies") || !clashProxiesRe.MatchString(t) {
		return nil, false
	}
	var doc struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(t), &doc); err != nil {
		return nil, false
	}
	skipped := map[string]int{}
	for _, p := range doc.Proxies {
		link, why := clashProxyLink(p)
		if why != "" {
			skipped[why]++
			continue
		}
		links = append(links, link)
	}
	if len(skipped) > 0 {
		Logf("info", "Clash subscription: %d of %d proxies read, skipped %s", len(links), len(doc.Proxies), clashSkippedSummary(skipped))
	}
	return links, true
}

// clashSkippedSummary is "ssr ×3, snell ×1", most frequent first.
func clashSkippedSummary(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s ×%d", k, m[k])
	}
	return strings.Join(parts, ", ")
}

// clashProxyLink is the share link for one Clash proxy, or why there is none.
func clashProxyLink(p map[string]interface{}) (link, why string) {
	typ := strings.ToLower(strings.TrimSpace(cStr(p["type"])))
	if typ == "" {
		return "", "an entry without a type"
	}
	// Reached through another proxy of the document. Read as an ordinary server
	// it would be dialled directly, and see the address the chain is there to
	// hide; raw JSON outbounds are refused for the same reason (chainedThrough).
	if via := strings.TrimSpace(cStr(p["dialer-proxy"])); via != "" {
		return "", typ + " (goes through another proxy: dialer-proxy)"
	}
	f := ConfigForm{
		Name:    strings.TrimSpace(cStr(p["name"])),
		Address: strings.TrimSpace(cStr(p["server"])),
		Port:    cInt(p["port"]),
	}
	var err error
	switch typ {
	case "ss":
		err = clashShadowsocks(&f, p)
	case "vmess", "vless", "trojan":
		err = clashStream(&f, typ, p)
	case "hysteria2", "hy2":
		clashHysteria2(&f, p)
	case "tuic":
		err = clashTUIC(&f, p)
	case "anytls":
		clashAnyTLS(&f, p)
	case "hysteria":
		clashHysteria(&f, p)
	case "wireguard":
		err = clashWireGuard(&f, p)
	case "socks5", "socks", "http":
		clashPlainProxy(&f, typ, p)
	case "ssh":
		// No share link exists for SSH: it becomes a sing-box outbound, stored
		// as a vair-json:// link like any other raw configuration.
		return clashSSHLink(p, f)
	default:
		return "", typ // a protocol nothing here runs
	}
	if err == nil {
		link, err = FormToURL(f)
	}
	if err != nil {
		return "", typ + " (" + err.Error() + ")"
	}
	return link, ""
}

func clashShadowsocks(f *ConfigForm, p map[string]interface{}) error {
	f.Protocol = "ss"
	f.Method = strings.ToLower(strings.TrimSpace(cStr(p["cipher"])))
	f.Password = cStr(p["password"])
	plugin := strings.ToLower(strings.TrimSpace(cStr(p["plugin"])))
	if plugin == "" {
		return nil
	}
	opts := cMap(p["plugin-opts"])
	switch plugin {
	case "obfs", "obfs-local", "simple-obfs":
		// SIP003: obfs-local;obfs=http|tls;obfs-host=…
		parts := []string{"obfs-local", "obfs=" + FirstNonEmpty(cStr(opts["mode"]), "http")}
		if h := cStr(opts["host"]); h != "" {
			parts = append(parts, "obfs-host="+h)
		}
		f.SSPlugin = strings.Join(parts, ";")
	case "v2ray-plugin":
		// SIP003: v2ray-plugin;mode=websocket;tls;host=…;path=…
		parts := []string{"v2ray-plugin", "mode=" + FirstNonEmpty(cStr(opts["mode"]), "websocket")}
		if cBool(opts["tls"]) {
			parts = append(parts, "tls")
		}
		if h := cStr(opts["host"]); h != "" {
			parts = append(parts, "host="+h)
		}
		if pa := cStr(opts["path"]); pa != "" {
			parts = append(parts, "path="+pa)
		}
		if v, set := opts["mux"]; set && !cBool(v) {
			parts = append(parts, "mux=0")
		}
		f.SSPlugin = strings.Join(parts, ";")
	case "shadow-tls":
		// SIP003-style options sing-box's shadowtls outbound is built from
		// (shadowtls.go): the camouflage site, the password, the version.
		parts := []string{"shadow-tls"}
		if h := cStr(opts["host"]); h != "" {
			parts = append(parts, "host="+h)
		}
		if pw := cStr(opts["password"]); pw != "" {
			parts = append(parts, "password="+pw)
		}
		if v := cInt(opts["version"]); v > 0 {
			parts = append(parts, "version="+strconv.Itoa(v))
		}
		if fp := strings.ToLower(strings.TrimSpace(cStr(p["client-fingerprint"]))); fp != "" {
			parts = append(parts, "fp="+fp)
		}
		f.SSPlugin = strings.Join(parts, ";")
	default:
		// restls, kcptun, gost-plugin, jls: kept by name, so the row says
		// which plugin it needs (UnsupportedReason).
		f.SSPlugin = plugin
	}
	return nil
}

// clashStream fills the VLESS / VMess / Trojan form: the user, the TLS or
// REALITY layer and the transport.
func clashStream(f *ConfigForm, typ string, p map[string]interface{}) error {
	f.Protocol = typ
	switch typ {
	case "vmess":
		f.UUID = strings.TrimSpace(cStr(p["uuid"]))
		f.AlterID = cInt(p["alterId"])
		f.Encryption = FirstNonEmpty(strings.ToLower(strings.TrimSpace(cStr(p["cipher"]))), "auto")
	case "vless":
		f.UUID = strings.TrimSpace(cStr(p["uuid"]))
		f.Flow = strings.TrimSpace(cStr(p["flow"]))
		if enc := strings.TrimSpace(cStr(p["encryption"])); enc != "" && !strings.EqualFold(enc, "none") {
			f.VLESSEncryption = enc
		}
	case "trojan":
		f.Password = cStr(p["password"])
	}

	// Security. Trojan is TLS by definition; VMess has no REALITY.
	reality := cMap(p["reality-opts"])
	switch {
	case reality != nil && typ != "vmess":
		f.Security = "reality"
		f.PublicKey = strings.TrimSpace(cStr(reality["public-key"]))
		f.ShortID = strings.TrimSpace(cStr(reality["short-id"]))
		f.SpiderX = cStr(reality["spider-x"])
	case typ == "trojan" || cBool(p["tls"]):
		f.Security = "tls"
	default:
		f.Security = "none"
	}
	if f.Security != "none" {
		f.SNI = strings.TrimSpace(FirstNonEmpty(cStr(p["servername"]), cStr(p["sni"])))
		f.ALPN = strings.Join(cStrings(p["alpn"]), ",")
		f.Fingerprint = strings.ToLower(strings.TrimSpace(cStr(p["client-fingerprint"])))
	}
	if f.Security == "tls" {
		f.AllowInsecure = cBool(p["skip-cert-verify"])
		// mihomo's "fingerprint" is the SHA-256 of the server's certificate —
		// what a link's pcs= is.
		if fp := strings.TrimSpace(cStr(p["fingerprint"])); fp != "" && ValidCertPins(fp) {
			f.PinnedCert = fp
		}
		if ech := cMap(p["ech-opts"]); ech != nil && cBool(ech["enable"]) {
			f.ECH = strings.TrimSpace(cStr(ech["config"]))
		}
	}

	// Transport. Clash's names are not the share link's: its "http" is the tcp
	// "http" disguise, its "h2" the HTTP/2 transport (type=http in a link).
	switch network := strings.ToLower(strings.TrimSpace(cStr(p["network"]))); network {
	case "", "tcp":
		f.Network = "tcp"
	case "ws":
		ws := cMap(p["ws-opts"])
		f.Network = "ws"
		if cBool(ws["v2ray-http-upgrade"]) {
			f.Network = "httpupgrade"
		}
		f.Path = FirstNonEmpty(cStr(ws["path"]), "/")
		f.HostHeader = clashHeader(ws["headers"], "Host")
		// Early data the way xray reads it, off the path (?ed=N); the
		// Sec-WebSocket-Protocol header is the one xray and sing-box use.
		if ed := cInt(ws["max-early-data"]); ed > 0 && f.Network == "ws" {
			if h := cStr(ws["early-data-header-name"]); h == "" || strings.EqualFold(h, "Sec-WebSocket-Protocol") {
				sep := "?"
				if strings.Contains(f.Path, "?") {
					sep = "&"
				}
				f.Path += sep + "ed=" + strconv.Itoa(ed)
			}
		}
	case "h2":
		h2 := cMap(p["h2-opts"])
		f.Network = "http"
		f.Path = cStr(h2["path"])
		f.HostHeader = strings.Join(cStrings(h2["host"]), ",")
	case "http":
		hp := cMap(p["http-opts"])
		f.Network = "tcp"
		if typ == "vmess" {
			f.HeaderType = "http"
		} else {
			f.HeaderTypeKCP = "http"
		}
		if paths := cStrings(hp["path"]); len(paths) > 0 {
			f.Path = paths[0]
		}
		f.HostHeader = clashHeader(hp["headers"], "Host")
	case "grpc":
		g := cMap(p["grpc-opts"])
		f.Network = "grpc"
		f.ServiceName = cStr(g["grpc-service-name"])
	case "xhttp":
		x := cMap(p["xhttp-opts"])
		f.Network = "xhttp"
		f.Path = FirstNonEmpty(cStr(x["path"]), "/")
		f.HostHeader = cStr(x["host"])
		f.GRPCMode = cStr(x["mode"])
	default:
		return fmt.Errorf("transport %q", network)
	}
	return nil
}

// clashHeader is one header's value from a headers mapping whose values are a
// string (ws-opts) or a list of them (http-opts): the first, comma-joined for
// the tcp disguise's Host list.
func clashHeader(v interface{}, name string) string {
	for k, val := range cMap(v) {
		if strings.EqualFold(k, name) {
			return strings.Join(cStrings(val), ",")
		}
	}
	return ""
}

func clashHysteria2(f *ConfigForm, p map[string]interface{}) {
	f.Protocol = "hysteria2"
	f.Password = FirstNonEmpty(cStr(p["password"]), cStr(p["auth"]))
	f.SNI = strings.TrimSpace(cStr(p["sni"]))
	f.ALPN = strings.Join(cStrings(p["alpn"]), ",")
	f.AllowInsecure = cBool(p["skip-cert-verify"])
	f.ObfsType = strings.ToLower(strings.TrimSpace(cStr(p["obfs"])))
	f.ObfsPassword = cStr(p["obfs-password"])
	f.PortHopping = strings.TrimSpace(cStr(p["ports"]))
	f.UpMbps, f.DownMbps = clashMbps(p["up"]), clashMbps(p["down"])
	f.PinSHA256 = strings.TrimSpace(cStr(p["fingerprint"]))
	if ech := cMap(p["ech-opts"]); ech != nil && cBool(ech["enable"]) {
		f.ECH = strings.TrimSpace(cStr(ech["config"]))
	}
}

// clashMbps reads a Clash bandwidth ("100 Mbps", "1 Gbps", 50) as whole Mbps;
// a bare number is Mbps already. "" for nothing usable.
func clashMbps(v interface{}) string {
	s := strings.ToLower(strings.TrimSpace(cStr(v)))
	if s == "" {
		return ""
	}
	i := 0
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	n, err := strconv.ParseFloat(s[:i], 64)
	if err != nil || n <= 0 {
		return ""
	}
	switch unit := strings.TrimSpace(s[i:]); {
	case strings.HasPrefix(unit, "g"):
		n *= 1000
	case strings.HasPrefix(unit, "k"):
		n /= 1000
	case unit == "bps" || unit == "b":
		n /= 1e6
	}
	if n < 1 {
		n = 1
	}
	return strconv.Itoa(int(math.Round(n)))
}

func clashTUIC(f *ConfigForm, p map[string]interface{}) error {
	f.Protocol = "tuic"
	if cStr(p["token"]) != "" && cStr(p["uuid"]) == "" {
		return fmt.Errorf("TUIC v4 (token)")
	}
	f.UUID = strings.TrimSpace(cStr(p["uuid"]))
	f.Password = cStr(p["password"])
	f.SNI = strings.TrimSpace(cStr(p["sni"]))
	f.ALPN = strings.Join(cStrings(p["alpn"]), ",")
	f.AllowInsecure = cBool(p["skip-cert-verify"])
	f.CongestionControl = strings.ToLower(strings.TrimSpace(cStr(p["congestion-controller"])))
	f.UDPRelayMode = strings.ToLower(strings.TrimSpace(cStr(p["udp-relay-mode"])))
	return nil
}

// clashHysteria is Hysteria v1: auth-str, the obfs password, up/down ("30
// Mbps", a bare number being Mbps), ports for hopping. A protocol other than
// udp is carried into the link, where the row says sing-box cannot run it.
func clashHysteria(f *ConfigForm, p map[string]interface{}) {
	f.Protocol = "hysteria"
	f.Password = FirstNonEmpty(cStr(p["auth-str"]), cStr(p["auth_str"]), cStr(p["auth"]))
	f.SNI = strings.TrimSpace(cStr(p["sni"]))
	f.ALPN = strings.Join(cStrings(p["alpn"]), ",")
	f.AllowInsecure = cBool(p["skip-cert-verify"])
	f.UpMbps, f.DownMbps = clashMbps(p["up"]), clashMbps(p["down"])
	f.ObfsPassword = cStr(p["obfs"])
	f.PortHopping = strings.TrimSpace(cStr(p["ports"]))
	if proto := strings.ToLower(strings.TrimSpace(cStr(p["protocol"]))); proto != "" && proto != "udp" {
		f.Extra = map[string]string{"protocol": proto}
	}
}

// clashSSHLink is a Clash ssh entry as sing-box's "ssh" outbound, in a
// vair-json:// link. mihomo's private-key is the key itself or a path to it.
func clashSSHLink(p map[string]interface{}, f ConfigForm) (link, why string) {
	if f.Address == "" || f.Port < 1 || f.Port > 65535 {
		return "", "ssh (no server address or port)"
	}
	ob := map[string]interface{}{
		"type": "ssh", "server": f.Address, "server_port": f.Port,
		"user": FirstNonEmpty(strings.TrimSpace(cStr(p["username"])), "root"),
	}
	if pw := cStr(p["password"]); pw != "" {
		ob["password"] = pw
	}
	if key := strings.TrimSpace(cStr(p["private-key"])); key != "" {
		if strings.Contains(key, "-----BEGIN") {
			ob["private_key"] = key
		} else {
			ob["private_key_path"] = key
		}
	}
	if pp := FirstNonEmpty(cStr(p["private-key-passphrase"]), cStr(p["private_key_passphrase"])); pp != "" {
		ob["private_key_passphrase"] = pp
	}
	if keys := cStrings(p["host-key"]); len(keys) > 0 {
		ob["host_key"] = keys
	}
	if algs := cStrings(p["host-key-algorithms"]); len(algs) > 0 {
		ob["host_key_algorithms"] = algs
	}
	n, err := ParseNode(encodeJSONLink(ob, f.Name))
	if err != nil {
		return "", "ssh (" + err.Error() + ")"
	}
	return n.Raw, ""
}

// clashAnyTLS: mihomo's idle-session settings have no place in a link and
// sing-box's defaults stand in for them.
func clashAnyTLS(f *ConfigForm, p map[string]interface{}) {
	f.Protocol = "anytls"
	f.Password = cStr(p["password"])
	f.SNI = strings.TrimSpace(cStr(p["sni"]))
	f.ALPN = strings.Join(cStrings(p["alpn"]), ",")
	f.Fingerprint = strings.ToLower(strings.TrimSpace(cStr(p["client-fingerprint"])))
	f.AllowInsecure = cBool(p["skip-cert-verify"])
}

func clashWireGuard(f *ConfigForm, p map[string]interface{}) error {
	f.Protocol = "wireguard"
	if cMap(p["amnezia-wg-option"]) != nil {
		return fmt.Errorf("AmneziaWG")
	}
	f.UUID = strings.TrimSpace(cStr(p["private-key"]))
	peer := p
	// Several peers in one entry: the first is the server this configuration
	// is, the way a link names one.
	if peers, _ := p["peers"].([]interface{}); len(peers) > 0 && f.Address == "" {
		peer = cMap(peers[0])
		f.Address, f.Port = strings.TrimSpace(cStr(peer["server"])), cInt(peer["port"])
	}
	f.PeerPublicKey = strings.TrimSpace(cStr(peer["public-key"]))
	f.PreSharedKey = strings.TrimSpace(FirstNonEmpty(cStr(peer["pre-shared-key"]), cStr(peer["preshared-key"])))
	var addrs []string
	for _, k := range []string{"ip", "ipv6"} {
		if a := strings.TrimSpace(cStr(p[k])); a != "" {
			addrs = append(addrs, a)
		}
	}
	f.Addresses = strings.Join(addrs, ",")
	f.MTU = cInt(p["mtu"])
	f.Reserved = clashReserved(peer["reserved"])
	if n := cInt(FirstNonEmpty(cStr(peer["persistent-keepalive"]), cStr(p["persistent-keepalive"]))); n > 0 {
		f.Extra = map[string]string{"keepalive": strconv.Itoa(n)}
	}
	return nil
}

// clashReserved is WireGuard's three reserved bytes as the link writes them
// ("1,2,3"), from a list of numbers or the base64 of the bytes.
func clashReserved(v interface{}) string {
	if list, ok := v.([]interface{}); ok {
		parts := make([]string, 0, len(list))
		for _, x := range list {
			parts = append(parts, strconv.Itoa(cInt(x)))
		}
		return strings.Join(parts, ",")
	}
	s := strings.TrimSpace(cStr(v))
	if s == "" {
		return ""
	}
	if strings.Contains(s, ",") {
		return s
	}
	for _, dec := range []func(string) ([]byte, error){base64.StdEncoding.DecodeString, base64.RawStdEncoding.DecodeString} {
		if b, err := dec(s); err == nil {
			parts := make([]string, len(b))
			for i, c := range b {
				parts[i] = strconv.Itoa(int(c))
			}
			return strings.Join(parts, ",")
		}
	}
	return s
}

func clashPlainProxy(f *ConfigForm, typ string, p map[string]interface{}) {
	f.Protocol = "socks"
	if typ == "http" {
		f.Protocol = "http"
	}
	f.UUID, f.Password = cStr(p["username"]), cStr(p["password"])
	if cBool(p["tls"]) {
		f.Security = "tls"
		f.SNI = strings.TrimSpace(cStr(p["sni"]))
		f.AllowInsecure = cBool(p["skip-cert-verify"])
	}
}

// ── YAML values, as a Clash document writes them ──────────────────────────────
//
// An unquoted value is whatever YAML makes of it: a password of digits is a
// number, a port may be a string, a flag may be "true".

func cStr(v interface{}) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return fmt.Sprint(v)
}

func cInt(v interface{}) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case uint64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	}
	return 0
}

func cBool(v interface{}) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "1", "yes", "on":
			return true
		}
	case int:
		return x != 0
	}
	return false
}

func cMap(v interface{}) map[string]interface{} {
	m, _ := v.(map[string]interface{})
	return m
}

// cStrings reads a list of strings, or one string as a list of one (a comma
// list is split, the way "alpn: h2,http/1.1" is sometimes written).
func cStrings(v interface{}) []string {
	var out []string
	switch x := v.(type) {
	case []interface{}:
		for _, e := range x {
			if s := strings.TrimSpace(cStr(e)); s != "" {
				out = append(out, s)
			}
		}
	case nil:
	default:
		for _, s := range strings.Split(cStr(x), ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}
