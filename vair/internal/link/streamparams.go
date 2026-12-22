package link

import (
	"encoding/json"
	"net/url"
	"strings"
)

// The transport and TLS half of a VLESS, Trojan or VMess link.
//
// The three protocols write it with the same query keys (the share-link
// format Xray proposed and v2rayN writes), so it is one struct, embedded in
// each protocol's params: p.Network, p.SNI and the rest read as before.
//
// Read from the link and kept as written, apart from what is folded at parse
// time: the transport and security names are lower-cased, and the spellings of
// "no TLS" seen in feeds (security=false, 0, off, no) read as "none". The
// transport's aliases (raw/tcp, splithttp/xhttp, http/h2, mkcp/kcp) are left
// as written — the table and the edit form show what the link says — and
// folded where a config is built (StreamNetwork).

type StreamParams struct {
	Network     string // as written: tcp/raw, ws, grpc, xhttp/splithttp, httpupgrade, kcp/mkcp, http/h2, quic
	Security    string // none, tls, reality
	Path        string
	Host2       string // the Host header; for h2 and the tcp "http" disguise a comma-separated list
	ServiceName string // gRPC service name
	Authority   string // gRPC :authority (authority=) — xray only
	Mode        string // gRPC gun|multi, xhttp auto|packet-up|stream-up|stream-one
	HeaderType  string // tcp: none|http; mKCP: none|srtp|utp|wechat-video|dtls|wireguard|dns
	Seed        string // mKCP seed
	Extra       string // xhttp extra= — a JSON object xray merges into xhttpSettings
	FinalMask   string // fm= — a JSON finalmask object (xray's)

	SNI         string
	ALPN        string
	Fingerprint string
	// AllowInsecure asks for the server's certificate not to be checked. xray
	// refuses to start with that set, so such a configuration runs on sing-box
	// when sing-box can carry it (EngineForNode).
	AllowInsecure bool
	// PinnedCertSHA256 (pcs=) is the SHA-256 of the server's certificate: the
	// connection is accepted from a server with exactly that certificate,
	// signed by anyone or by nobody. The replacement xray offers for
	// allowInsecure. VerifyCertName (vcn=) is the name the certificate is
	// checked against when it is not the SNI.
	PinnedCertSHA256 string
	VerifyCertName   string
	ECH              string // ech= — echConfigList: base64, or "domain+https://DoH" — xray only

	PublicKey     string // REALITY pbk=
	ShortID       string // REALITY sid=
	SpiderX       string // REALITY spx=
	Mldsa65Verify string // REALITY pqv= — the post-quantum ML-DSA-65 verify key, xray only
}

// parseStreamQuery reads the transport and TLS keys of a share link.
// defSecurity is the protocol's own default for a link without security= —
// "none" for VLESS and VMess, "tls" for Trojan.
func parseStreamQuery(q url.Values, defSecurity string) StreamParams {
	get := q.Get
	trim := func(k string) string { return strings.TrimSpace(q.Get(k)) }
	sp := StreamParams{
		Network:     strings.ToLower(trim("type")),
		Security:    linkSecurity(get("security"), defSecurity),
		Path:        get("path"),
		Host2:       get("host"),
		ServiceName: get("serviceName"),
		Authority:   trim("authority"),
		Mode:        get("mode"),
		HeaderType:  strings.ToLower(trim("headerType")),
		Seed:        get("seed"),
		Extra:       trim("extra"),
		FinalMask:   trim("fm"),

		SNI:              FirstNonEmpty(get("sni"), get("peer")), // peer= is the older trojan clients'
		ALPN:             get("alpn"),
		Fingerprint:      get("fp"),
		AllowInsecure:    truthyFlag(get("allowInsecure")),
		PinnedCertSHA256: trim("pcs"),
		VerifyCertName:   trim("vcn"),
		ECH:              strings.ReplaceAll(trim("ech"), " ", "+"), // "domain+https://…", or base64: a "+" in both, never a space

		PublicKey:     get("pbk"),
		ShortID:       get("sid"),
		SpiderX:       get("spx"),
		Mldsa65Verify: trim("pqv"),
	}
	if sp.Network == "" {
		sp.Network = "tcp"
	}
	return sp
}

// linkSecurity is a link's security= as the builders read it.
func linkSecurity(s, def string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "":
		return def
	case "false", "0", "off", "no":
		// Seen in feeds for "no TLS at all"; xray stops on it ("Unknown
		// security").
		return "none"
	}
	return s
}

// StreamNetwork folds a transport's spellings into the one name the config
// builders switch on: tcp, ws, grpc, h2, httpupgrade, xhttp, kcp, quic.
func StreamNetwork(network string) string {
	switch n := strings.ToLower(strings.TrimSpace(network)); n {
	case "", "tcp", "raw", "none":
		return "tcp"
	case "websocket":
		return "ws"
	case "gun":
		return "grpc"
	case "http":
		return "h2"
	case "splithttp":
		return "xhttp"
	case "mkcp":
		return "kcp"
	default:
		return n
	}
}

// network is the link's transport under its one name (StreamNetwork).
func (sp *StreamParams) TransportName() string { return StreamNetwork(sp.Network) }

// TLSServerName is the name a TLS handshake presents. Like v2rayN: without an
// sni= it is the Host header's — for a CDN configuration dialled by IP that is
// the only name the edge answers to — and only then the server's own address,
// which the caller supplies (preResolveHost writes it into SNI).
func (sp *StreamParams) TLSServerName() string {
	return FirstNonEmpty(sp.SNI, firstHost(sp.Host2))
}

// stream is the transport and TLS half of a VLESS, Trojan or VMess node; nil
// for every other kind.
func (n *Node) Stream() *StreamParams {
	if n == nil {
		return nil
	}
	switch {
	case n.Vless != nil:
		return &n.Vless.StreamParams
	case n.Trojan != nil:
		return &n.Trojan.StreamParams
	case n.Vmess != nil:
		return &n.Vmess.StreamParams
	}
	return nil
}

// firstHost is the first name of a comma-separated host= list.
func firstHost(s string) string {
	if i := strings.IndexByte(s, ','); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// JSONObject parses s as a JSON object; nil when it is not one.
func JSONObject(s string) map[string]interface{} {
	s = strings.TrimSpace(s)
	if s == "" || s[0] != '{' {
		return nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil
	}
	return m
}

// truthyFlag reads a flag of a vmess link's JSON, which producers write as
// "1", 1, true or "true".
func truthyFlag(v any) bool {
	switch x := v.(type) {
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "1", "true":
			return true
		}
	case bool:
		return x
	case float64:
		return x != 0
	}
	return false
}
