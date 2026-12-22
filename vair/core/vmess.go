package core

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// VMess has two URL forms in the wild:
//
//   1. base64-of-JSON: `vmess://<base64 of {"v":2,"ps":...,"add":...}>`
//      This is what 99% of subscription feeds emit. JSON keys are short
//      single-letter / lowercase strings. `port` and `aid` may be sent as
//      either int or string depending on the producer, so we type-switch.
//
//   2. Standard-URI variant: `vmess://uuid@host:port?type=...&host=...#name`
//      Less common but supported by some Android clients. Mirrors the VLESS
//      URI shape exactly. We fall through to this form when base64 decoding
//      fails OR the decoded blob doesn't look like JSON.
//
// VmessParams.AlterID defaults to 0 (AEAD mode); ancient VMess deployments
// used non-zero alterId for the legacy MD5-based auth which is deprecated.
// xray still accepts it via the `users[].alterId` field.

type VmessParams struct {
	// Security here is transport-layer security: none / tls (VMess has no
	// REALITY). HeaderType is the tcp disguise, and the mKCP one.
	StreamParams
	Raw     string
	UUID    string
	Host    string
	Port    int
	Name    string
	AlterID int
	Scy     string // user encryption: auto / none / aes-128-gcm / chacha20-poly1305
}

// vmessLink mirrors the JSON layout that form carries. `Port` and `Aid` are
// `any` so we can accept either int or string values without unmarshalling
// errors — some producers write "443", others write 443.
type vmessLink struct {
	V    any    `json:"v"`
	Ps   string `json:"ps"`
	Add  string `json:"add"`
	Port any    `json:"port"`
	ID   string `json:"id"`
	Aid  any    `json:"aid"`
	Scy  string `json:"scy"`
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host"`
	Path string `json:"path"`
	// TLS is `any`: some feeds write a bool (`"tls": false`) or number instead of
	// the usual string ("tls" / "" / "none"). A string field would fail the whole
	// JSON unmarshal and the config would be wrongly rejected ("empty uuid").
	TLS  any    `json:"tls"`
	SNI  string `json:"sni"`
	ALPN string `json:"alpn"`
	FP   string `json:"fp"`
	// What v2rayN writes besides: the certificate check switched off
	// ("insecure", "1"/"0" or a bool), and the pin and the name to check it
	// against. Omitted when empty, so a link the edit form writes is unchanged
	// for a server that has none of them.
	Insecure any    `json:"insecure,omitempty"`
	PCS      string `json:"pcs,omitempty"`
	VCN      string `json:"vcn,omitempty"`
}

func parseVmess(raw string) (*VmessParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "vmess://") {
		return nil, fmt.Errorf("not a vmess URL")
	}
	// Strip scheme + optional fragment (some producers append #name after
	// the base64 blob; that fragment is decorative — the inner JSON's "ps"
	// is authoritative for links of this form).
	body := nodeBody(raw[len("vmess://"):])
	body = strings.TrimSpace(body)
	frag := ""
	if i := strings.LastIndex(raw, "#"); i >= 0 {
		// Decode the fragment if present (overrides ps when set).
		if dec, err := url.QueryUnescape(raw[i+1:]); err == nil {
			frag = dec
		}
	}

	// Try base64-of-JSON first (the common form). Match fetchURL's tolerant
	// 4-variant decoder so URL-safe alphabets and missing padding both work.
	if p, err := tryParseVmessBase64(raw, body, frag); err == nil {
		return p, nil
	}
	// Fall back to standard-URI form.
	return tryParseVmessStandardURI(raw, frag)
}

func tryParseVmessBase64(raw, body, fragName string) (*VmessParams, error) {
	// Drop trailing junk glued after the base64 body (e.g. "[name]@channel"),
	// which would otherwise fail the decode and fall through to the URI parser.
	body = base64Prefix(strings.TrimSpace(body))
	var decoded []byte
	var err error
	// Try in this order: std → std-no-pad → URL → URL-no-pad. Same set as fetchURL.
	for _, dec := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
	} {
		if decoded, err = dec(body); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("vmess base64: %w", err)
	}
	var l vmessLink
	if err := json.Unmarshal(decoded, &l); err != nil {
		return nil, fmt.Errorf("vmess json: %w", err)
	}
	if l.ID == "" || l.Add == "" {
		return nil, fmt.Errorf("vmess: missing id/add")
	}
	p := &VmessParams{
		Raw:  raw,
		UUID: l.ID,
		Host: l.Add,
		Scy:  strings.ToLower(strings.TrimSpace(l.Scy)),
		StreamParams: StreamParams{
			Network:          strings.ToLower(strings.TrimSpace(l.Net)),
			Path:             l.Path,
			Host2:            l.Host,
			ServiceName:      l.Path, // grpc producers cram serviceName into "path"
			SNI:              l.SNI,
			ALPN:             l.ALPN,
			Fingerprint:      l.FP,
			HeaderType:       strings.ToLower(strings.TrimSpace(l.Type)),
			AllowInsecure:    truthyFlag(l.Insecure),
			PinnedCertSHA256: strings.TrimSpace(l.PCS),
			VerifyCertName:   strings.TrimSpace(l.VCN),
		},
	}
	if p.Network == "" {
		p.Network = "tcp"
	}
	// "type" and "path" mean a different thing per transport (v2rayN's
	// reading): for mKCP "type" is the disguise and "path" the seed; for xhttp
	// and gRPC "type" is the mode, and for gRPC "host" is the :authority. Path,
	// Host2 and HeaderType keep what the link wrote — the identity of a link
	// (dedup.go) was built from them before these were read.
	switch streamNetwork(p.Network) {
	case "kcp":
		p.Seed = l.Path
	case "xhttp":
		p.Mode = strings.TrimSpace(l.Type)
	case "grpc":
		p.Mode = strings.TrimSpace(l.Type)
		p.Authority = strings.TrimSpace(l.Host)
	}
	if p.Scy == "" {
		p.Scy = "auto"
	}
	p.Port = anyToInt(l.Port, 443)
	p.AlterID = anyToInt(l.Aid, 0)
	// security: TLS on/off. Producers use "tls" / "" / "none" / "xtls" etc.
	tls := strings.ToLower(strings.TrimSpace(anyToStr(l.TLS)))
	if tls == "tls" || tls == "reality" || tls == "xtls" {
		p.Security = "tls"
	} else {
		p.Security = "none"
	}
	// Name: explicit fragment beats inline ps (the fragment is the editable
	// display label after a `disambiguateNames` rename, so respect it).
	if fragName != "" {
		p.Name = fragName
	} else if l.Ps != "" {
		p.Name = l.Ps
	} else {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	return p, nil
}

func tryParseVmessStandardURI(raw, fragName string) (*VmessParams, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("vmess url.Parse: %w", err)
	}
	p := &VmessParams{Raw: raw}
	p.UUID = u.User.Username()
	if p.UUID == "" {
		return nil, fmt.Errorf("vmess: empty uuid")
	}
	p.Host = u.Hostname()
	if p.Host == "" {
		return nil, fmt.Errorf("vmess: empty host")
	}
	if port := u.Port(); port == "" {
		p.Port = 443
	} else if p.Port, err = strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("vmess bad port: %w", err)
	}
	q := u.Query()
	get := func(k string) string { return q.Get(k) }
	p.StreamParams = parseStreamQuery(q, "none")
	// A VMess URI sometimes carries `security` and sometimes `encryption` for
	// the same thing, depending on what produced it — accept either.
	tls := strings.ToLower(get("security"))
	if tls == "" {
		tls = strings.ToLower(get("encryption"))
	}
	if tls == "tls" || tls == "reality" || tls == "xtls" {
		p.Security = "tls"
	} else {
		p.Security = "none"
	}
	// VMess has no REALITY: whatever its link says, the stream is TLS or
	// nothing, so REALITY's keys are not read off it.
	p.PublicKey, p.ShortID, p.SpiderX, p.Mldsa65Verify = "", "", "", ""
	p.Scy = strings.ToLower(get("scy"))
	if p.Scy == "" {
		p.Scy = "auto"
	}
	if aid := get("aid"); aid != "" {
		if v, err := strconv.Atoi(aid); err == nil {
			p.AlterID = v
		}
	}
	if fragName != "" {
		p.Name = fragName
	} else if u.Fragment != "" {
		p.Name = u.Fragment
	} else {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	return p, nil
}

// anyToInt extracts an int from a JSON value that could be a float64 (the
// default for JSON numbers in Go) or a string (when the producer over-quoted).
func anyToInt(v any, dflt int) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return dflt
		}
		if n, err := strconv.Atoi(s); err == nil {
			return n
		}
	}
	return dflt
}

// anyToStr coerces a JSON value that should be a string but may arrive as a bool
// or number (some vmess feeds write `"tls": false`). For booleans true → "tls".
func anyToStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "tls"
		}
		return ""
	case float64:
		if x != 0 {
			return "tls"
		}
		return ""
	}
	return ""
}
