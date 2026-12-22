package core

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Hysteria2 is a QUIC/HTTP-3 based protocol handled by sing-box (xray-core
// has no usable Hysteria2 outbound). De-facto URL grammar:
//
//   hysteria2://auth@host:port?obfs=salamander&obfs-password=...&sni=...
//              &insecure=1&pinSHA256=...&alpn=h3#name
//
// `hy2://` is an accepted alias for the same scheme. The userinfo is the
// auth string (sing-box calls it "password"); it may itself contain a ':'
// so we rejoin user:pass exactly like Trojan. Hysteria2 always runs over
// TLS — there is no plaintext mode — so Security is hard-coded to "tls"
// and Network to "quic" for the UI.

type Hysteria2Params struct {
	Raw          string
	Password     string // auth string (sing-box "password")
	Host         string
	Port         int
	Name         string
	SNI          string
	ALPN         string // comma-separated; defaults to h3 at outbound build time
	Insecure     bool
	ObfsType     string // e.g. "salamander"; empty = no obfuscation
	ObfsPassword string
	PinSHA256    string // certificate pin; parsed for completeness/display
	Ports        string // port hopping (mport= / ports=): "20000-30000,443"
	Network      string // UI display: always "quic"
	Security     string // UI display: always "tls"
}

func parseHysteria2(raw string) (*Hysteria2Params, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "hysteria2://") && !strings.HasPrefix(raw, "hy2://") {
		return nil, fmt.Errorf("not a hysteria2 URL")
	}
	// Canonicalise the hy2:// alias so url.Parse sees one scheme. The scheme
	// string is irrelevant past parsing — we dispatch on Node.Kind.
	if strings.HasPrefix(raw, "hy2://") {
		raw = "hysteria2://" + strings.TrimPrefix(raw, "hy2://")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &Hysteria2Params{Raw: raw, Network: "quic", Security: "tls"}
	// Auth lives in userinfo. Like Trojan, accept both "auth@host" and
	// "user:pass@host" — rejoin so a literal ':' in the auth survives.
	if u.User != nil {
		if pw, has := u.User.Password(); has && pw != "" {
			p.Password = u.User.Username() + ":" + pw
		} else {
			p.Password = u.User.Username()
		}
	}
	if p.Password == "" {
		return nil, fmt.Errorf("empty auth/password")
	}
	p.Host = u.Hostname()
	if p.Host == "" {
		return nil, fmt.Errorf("empty host")
	}
	if port := u.Port(); port == "" {
		p.Port = 443
	} else if p.Port, err = strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("bad port: %w", err)
	}
	p.Name = u.Fragment
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	q := u.Query()
	get := func(k string) string { return q.Get(k) }
	p.SNI = get("sni")
	p.ALPN = get("alpn")
	// insecure / allowInsecure, "1" or "true" — all seen in the wild.
	p.Insecure = get("insecure") == "1" || get("insecure") == "true" ||
		get("allowInsecure") == "1" || get("allowInsecure") == "true"
	p.ObfsType = get("obfs")
	p.ObfsPassword = firstNonEmpty(get("obfs-password"), get("obfsParam"))
	p.PinSHA256 = get("pinSHA256")
	p.Ports = strings.TrimSpace(firstNonEmpty(get("mport"), get("ports")))
	return p, nil
}
