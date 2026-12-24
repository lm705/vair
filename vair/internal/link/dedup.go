package link

// Canonical de-duplication.
//
// The old dedup key was the raw URL minus its "#name" fragment. That misses the
// very common case where two feeds export the SAME server with the parameters
// written differently: reordered query strings (`?type=ws&security=tls` vs
// `?security=tls&type=ws`), transport aliases (xray accepts `type=raw` and
// `type=tcp` for the same RAW/TCP transport), omitted-vs-explicit defaults
// (`security` absent means `none`), upper/lower-case hosts and UUIDs, vmess
// links whose base64 JSON has its keys in another order, and so on. Textually
// different, functionally identical — and the old key kept them all.
//
// DedupKey builds the key from the PARSED node instead: the parsers already fill
// protocol defaults, so field-by-field extraction is inherently order- and
// encoding-independent. On top of that we normalise known aliases below.
//
// Design rule — asymmetric risk: merging two configs that are NOT the same hides
// a config the user may need (bad), while failing to merge two that are leaves a
// duplicate (harmless). So we only normalise equivalences that are certain, and
// keep every field that can change how the connection is made (flow, fp, pbk,
// sid, alpn, allowInsecure…) as part of the identity. Anything that fails to
// parse falls back to the old exact-body key.

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net"
	"sort"
	"strings"
)

// networkAliases maps transport spellings that mean the same thing.
// Xray renamed the TCP transport to "raw" (both spellings are accepted and
// identical); "h2" is the older name of the HTTP/2 transport; sing-box/xray
// call the same split-HTTP transport "xhttp" or "splithttp"; "gun" is an old
// alias of gRPC; mKCP appears as both "kcp" and "mkcp".
var networkAliases = map[string]string{
	"":            "tcp",
	"raw":         "tcp",
	"tcp":         "tcp",
	"none":        "tcp",
	"h2":          "http",
	"http":        "http",
	"ws":          "ws",
	"websocket":   "ws",
	"grpc":        "grpc",
	"gun":         "grpc",
	"kcp":         "kcp",
	"mkcp":        "kcp",
	"quic":        "quic",
	"xhttp":       "xhttp",
	"splithttp":   "xhttp",
	"httpupgrade": "httpupgrade",
}

// securityAliases normalises the TLS-layer spelling. NOTE: "reality" is kept
// DISTINCT from "tls" — they are different handshakes, not aliases.
var securityAliases = map[string]string{
	"":     "none",
	"none": "none",
	"tls":  "tls",
	"xtls": "xtls",
}

// ShownNetwork is the transport as the table shows, sorts and filters it, and
// as the edit form reads it. Xray renamed TCP to "raw" and treats the two
// spellings as one transport, so they are shown as one: a subscription that
// writes type=raw no longer looks like a different transport from one that
// writes type=tcp. The link itself is left as it was.
func ShownNetwork(s string) string {
	s = strings.ToLower(s)
	if s == "raw" {
		return "tcp"
	}
	return s
}

func NormNetwork(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if v, ok := networkAliases[s]; ok {
		return v
	}
	return s
}

func NormSecurity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if v, ok := securityAliases[s]; ok {
		return v
	}
	return s // reality, and anything unknown, kept verbatim
}

// normHost lowercases the host, drops a trailing root dot and normalises IP
// literals (IPv6 bracket forms / zero-compression) to their canonical text.
func normHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}

// normPath normalises a transport path. Producers write "" and "/" for the same
// default path on the HTTP-family transports, so they are folded together
// there; other transports keep the value verbatim (grpc serviceName is a name,
// not a path).
func normPath(network, p string) string {
	p = strings.TrimSpace(p)
	switch network {
	case "ws", "http", "xhttp", "httpupgrade":
		if p == "" {
			return "/"
		}
	}
	return p
}

// normALPN normalises an ALPN list: lower-cased, de-spaced and SORTED, so the
// same protocol set written in a different order is one key.
func normALPN(s string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(s)), ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func boolKey(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// DedupKey returns the canonical identity of a node URL: two configs that
// connect to the same endpoint in the same way produce the same key regardless
// of how their URL was written. Unparseable input falls back to the exact body
// (old behaviour), so nothing is ever merged by accident.
func DedupKey(raw string) string {
	raw = strings.TrimSpace(raw)
	n, err := ParseNode(raw)
	if err != nil || n == nil {
		return "?\x00" + NodeBody(raw)
	}
	// f joins the fixed field list with a separator that cannot appear in the
	// values, so distinct field layouts can never collide.
	f := func(parts ...string) string { return strings.Join(parts, "\x00") }
	host := normHost(n.Host)
	port := fmt.Sprint(n.Port)

	switch {
	case n.JSON != nil:
		// The outbound itself, re-encoded with sorted keys and without its tag:
		// the same object written in another order, or tagged differently, is
		// the same config.
		b, _ := json.Marshal(n.JSON.Outbound)
		return f("json", string(b))

	case n.Vless != nil:
		p := n.Vless
		net_ := NormNetwork(p.Network)
		return f("vless", host, port, strings.ToLower(strings.TrimSpace(p.UUID)),
			net_, NormSecurity(p.Security),
			normPath(net_, p.Path), strings.ToLower(strings.TrimSpace(p.Host2)),
			strings.TrimSpace(p.ServiceName),
			strings.ToLower(strings.TrimSpace(p.SNI)), normALPN(p.ALPN),
			strings.ToLower(strings.TrimSpace(p.Fingerprint)),
			strings.TrimSpace(p.Flow), strings.TrimSpace(p.PublicKey),
			strings.ToLower(strings.TrimSpace(p.ShortID)), strings.TrimSpace(p.SpiderX),
			boolKey(p.AllowInsecure)) + certCheckKey(p.PinnedCertSHA256, p.VerifyCertName) +
			vlessEncryptionKey(p) + streamExtrasKey(&p.StreamParams, true) + streamShapeKey(&p.StreamParams)

	case n.Trojan != nil:
		p := n.Trojan
		net_ := NormNetwork(p.Network)
		return f("trojan", host, port, p.Password, // password is case-sensitive
			net_, NormSecurity(p.Security),
			normPath(net_, p.Path), strings.ToLower(strings.TrimSpace(p.Host2)),
			strings.TrimSpace(p.ServiceName),
			strings.ToLower(strings.TrimSpace(p.SNI)), normALPN(p.ALPN),
			strings.ToLower(strings.TrimSpace(p.Fingerprint)),
			strings.TrimSpace(p.PublicKey), strings.ToLower(strings.TrimSpace(p.ShortID)),
			strings.TrimSpace(p.SpiderX), boolKey(p.AllowInsecure)) + certCheckKey(p.PinnedCertSHA256, p.VerifyCertName) +
			streamExtrasKey(&p.StreamParams, true) + streamShapeKey(&p.StreamParams)

	case n.Vmess != nil:
		p := n.Vmess
		net_ := NormNetwork(p.Network)
		scy := strings.ToLower(strings.TrimSpace(p.Scy))
		if scy == "" {
			scy = "auto" // what the field means when it is absent
		}
		hdr := strings.ToLower(strings.TrimSpace(p.HeaderType))
		if hdr == "" {
			hdr = "none"
		}
		return f("vmess", host, port, strings.ToLower(strings.TrimSpace(p.UUID)),
			fmt.Sprint(p.AlterID), scy, net_, NormSecurity(p.Security), hdr,
			normPath(net_, p.Path), strings.ToLower(strings.TrimSpace(p.Host2)),
			strings.TrimSpace(p.ServiceName),
			strings.ToLower(strings.TrimSpace(p.SNI)), normALPN(p.ALPN),
			strings.ToLower(strings.TrimSpace(p.Fingerprint))) +
			vmessCertKey(p) + certCheckKey(p.PinnedCertSHA256, p.VerifyCertName) +
			streamExtrasKey(&p.StreamParams, !strings.EqualFold(strings.TrimSpace(p.Authority), strings.TrimSpace(p.Host2))) +
			vmessShapeKey(p)

	case n.SS != nil:
		p := n.SS
		// The method name is case-insensitive; the password is not. The plugin
		// string is part of how the connection is made, so it stays in the key.
		return f("ss", host, port,
			strings.ToLower(strings.TrimSpace(p.Method)), p.Password,
			strings.TrimSpace(p.PluginName), strings.TrimSpace(p.PluginOpts))

	case n.Hysteria2 != nil:
		p := n.Hysteria2
		return f("hysteria2", host, port, p.Password,
			strings.ToLower(strings.TrimSpace(p.SNI)), normALPN(p.ALPN),
			strings.ToLower(strings.TrimSpace(p.ObfsType)), p.ObfsPassword,
			strings.TrimSpace(p.PinSHA256), boolKey(p.Insecure)) + hopKey(p.Ports) +
			streamExtrasKey(&StreamParams{ECH: p.ECH}, false) + speedKey(p.UpMbps, p.DownMbps)

	case n.Hysteria != nil:
		p := n.Hysteria
		return f("hysteria", host, port, p.Auth,
			strings.ToLower(strings.TrimSpace(p.SNI)), normALPN(p.ALPN), p.Obfs,
			strings.ToLower(p.Protocol), fmt.Sprint(p.UpMbps), fmt.Sprint(p.DownMbps), boolKey(p.Insecure)) +
			hopKey(p.Ports)

	case n.AnyTLS != nil:
		p := n.AnyTLS
		return f("anytls", host, port, p.Password, // the password is case-sensitive
			strings.ToLower(strings.TrimSpace(p.SNI)), normALPN(p.ALPN),
			strings.ToLower(strings.TrimSpace(p.Fingerprint)), boolKey(p.Insecure))

	case n.TUIC != nil:
		p := n.TUIC
		return f("tuic", host, port,
			strings.ToLower(strings.TrimSpace(p.UUID)), p.Password,
			strings.ToLower(strings.TrimSpace(p.SNI)), normALPN(p.ALPN),
			strings.ToLower(strings.TrimSpace(p.CongestionControl)),
			strings.ToLower(strings.TrimSpace(p.UDPRelayMode)), boolKey(p.Insecure))
	}
	// Parsed, but no protocol payload we know how to canonicalise.
	return "?\x00" + NodeBody(raw)
}

// certCheckKey is the certificate pin and the name to check, as part of the
// identity — appended only when a link has them, so every key written before
// they existed (the store keeps a hash of it) stays the same. The pin is
// written one way: the same certificate as "AB:CD:…" and "abcd…" is one server.
func certCheckKey(pin, name string) string {
	if pin == "" && name == "" {
		return ""
	}
	pin = strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(pin))
	return "\x00pcs=" + pin + "\x00vcn=" + strings.ToLower(strings.TrimSpace(name))
}

// vlessEncryptionKey is VLESS Encryption as part of the identity: a link with
// encryption= and one without are different handshakes. Appended only when a
// link has it, like certCheckKey, so "encryption=none" and no encryption= are
// one key, the one written before the field was read.
func vlessEncryptionKey(p *VlessParams) string {
	if !p.HasEncryption() {
		return ""
	}
	return "\x00enc=" + strings.TrimSpace(p.Encryption)
}

// vmessCertKey is the "insecure" flag of a vmess link, which was not read
// before: appended only when it is set.
func vmessCertKey(p *VmessParams) string {
	if !p.AllowInsecure {
		return ""
	}
	return "\x00insecure=1"
}

// streamExtrasKey is the part of a link xray reads and nothing did before —
// xhttp's extra=, a finalmask (fm=), ECH (ech=), REALITY's post-quantum key
// (pqv=), gRPC's authority= — each appended only when a link has it, so the key
// of every other link stays the one already stored. withAuthority is false
// for a vmess link whose authority is only its host field read again.
func streamExtrasKey(sp *StreamParams, withAuthority bool) string {
	var b strings.Builder
	add := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			b.WriteString("\x00" + k + "=" + v)
		}
	}
	add("extra", sp.Extra)
	add("fm", sp.FinalMask)
	add("ech", sp.ECH)
	add("pqv", sp.Mldsa65Verify)
	if withAuthority {
		add("auth", strings.ToLower(sp.Authority))
	}
	return b.String()
}

// streamShapeKey is the rest of what a transport is told: the tcp and mKCP
// disguise (headerType=), the gRPC and xhttp mode, the mKCP seed. Two links
// that differ in one of them reach the server differently, and only one of the
// two may work. Appended when it is not what the transport does by default.
func streamShapeKey(sp *StreamParams) string {
	var b strings.Builder
	add := func(k, v, def string) {
		if v = strings.TrimSpace(v); v != "" && v != "none" && v != def {
			b.WriteString("\x00" + k + "=" + v)
		}
	}
	switch sp.TransportName() {
	case "tcp":
		add("hdr", strings.ToLower(sp.HeaderType), "")
	case "kcp":
		add("hdr", strings.ToLower(sp.HeaderType), "")
		add("seed", sp.Seed, "")
	case "grpc":
		add("mode", strings.ToLower(sp.Mode), "gun")
	case "xhttp":
		add("mode", strings.ToLower(sp.Mode), "auto")
	}
	return b.String()
}

// vmessShapeKey is streamShapeKey for a vmess link, whose key has always had
// its "type" and "path": the mode and the seed only when they are not those two
// read again, as they are in every link of the JSON form.
func vmessShapeKey(p *VmessParams) string {
	sp := p.StreamParams
	if strings.EqualFold(sp.Mode, sp.HeaderType) {
		sp.Mode = ""
	}
	if sp.Seed == sp.Path {
		sp.Seed = ""
	}
	sp.HeaderType = ""
	return streamShapeKey(&sp)
}

// speedKey is Hysteria2's bandwidth, added only when a link gives it, so that
// every other link keeps the key it had.
func speedKey(up, down int) string {
	if up == 0 && down == 0 {
		return ""
	}
	return fmt.Sprintf("\x00mbps=%d/%d", up, down)
}

// hopKey is a port-hopping list as part of the identity, when there is one.
func hopKey(ports string) string {
	if ports = strings.ReplaceAll(ports, " ", ""); ports == "" {
		return ""
	}
	return "\x00hop=" + ports
}

// DedupHash is DedupKey as a number: a 64-bit FNV-1a hash, the key a server goes
// by in the database and the measurement history. Collisions are astronomically
// unlikely and would at worst hide one configuration as another's duplicate.
func DedupHash(raw string) int64 {
	h := fnv.New64a()
	h.Write([]byte(DedupKey(raw))) //nolint:errcheck
	return int64(h.Sum64())
}
