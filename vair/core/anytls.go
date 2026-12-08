package core

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// AnyTLS — a proxy protocol that runs inside one TLS connection and shapes its
// traffic (padding, session reuse) so the connection looks like ordinary TLS.
// sing-box has it (from 1.12); xray does not, so an AnyTLS configuration runs
// on sing-box, as Hysteria2 and TUIC do.
//
// The share link, as anytls-go's docs/uri_scheme.md defines it:
//
//	anytls://password@host[:port]/?sni=…&insecure=1#name
//
// The port is 443 when it is left out. sni= is the TLS name — an IP there
// means no SNI is sent, which is also what a TLS stack does with an IP name.
// The scheme defines nothing else and lets other clients add their own; the
// two they add, fp= (the uTLS fingerprint) and alpn=, are read too.

type AnyTLSParams struct {
	Raw         string
	Password    string
	Host        string
	Port        int
	Name        string
	SNI         string
	ALPN        string // comma-separated
	Fingerprint string // uTLS; Settings' fingerprint when empty or unknown to sing-box
	Insecure    bool
	Network     string // UI display: always "tcp"
	Security    string // UI display: always "tls"
}

func parseAnyTLS(raw string) (*AnyTLSParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "anytls://") {
		return nil, fmt.Errorf("not an anytls URL")
	}
	base, name := splitFragment(raw)
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &AnyTLSParams{Raw: raw, Network: "tcp", Security: "tls"}
	// The password is the userinfo; one with a ':' in it is written as
	// user:pass by some producers, and is rejoined as for Hysteria2.
	if u.User != nil {
		if pw, has := u.User.Password(); has {
			p.Password = u.User.Username() + ":" + pw
		} else {
			p.Password = u.User.Username()
		}
	}
	if p.Password == "" {
		return nil, fmt.Errorf("empty password")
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
	p.Name = name
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	q := u.Query()
	get := func(k string) string { return strings.TrimSpace(q.Get(k)) }
	p.SNI = firstNonEmpty(get("sni"), get("peer"))
	p.ALPN = get("alpn")
	p.Fingerprint = firstNonEmpty(get("fp"), get("fingerprint"))
	switch strings.ToLower(firstNonEmpty(get("insecure"), get("allowInsecure"))) {
	case "1", "true":
		p.Insecure = true
	}
	return p, nil
}

// singboxOutboundAnyTLS builds the sing-box "anytls" outbound. TLS is not
// optional for it. The idle-session settings keep sing-box's defaults.
func singboxOutboundAnyTLS(p *AnyTLSParams) map[string]interface{} {
	if p == nil {
		return nil
	}
	tls := map[string]interface{}{"enabled": true}
	if sni := firstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	if p.Insecure {
		tls["insecure"] = true
	}
	if a := splitALPN(p.ALPN); len(a) > 0 {
		tls["alpn"] = a
	}
	// A browser's ClientHello, as for every other TLS configuration here: the
	// link's fingerprint when sing-box knows it, otherwise the one in Settings.
	fp := strings.ToLower(p.Fingerprint)
	if !singboxFingerprints[fp] {
		fp = currentTLSFingerprint()
	}
	tls["utls"] = map[string]interface{}{"enabled": true, "fingerprint": fp}
	return map[string]interface{}{
		"type":        "anytls",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"password":    p.Password,
		"tls":         tls,
	}
}

// serializeAnyTLS writes the form as an anytls:// link.
func serializeAnyTLS(f ConfigForm) (string, error) {
	if f.Password == "" {
		return "", fmt.Errorf("password is required")
	}
	q := url.Values{}
	setNonEmpty(q, "sni", strings.TrimSpace(f.SNI))
	setNonEmpty(q, "alpn", strings.TrimSpace(f.ALPN))
	setNonEmpty(q, "fp", strings.TrimSpace(f.Fingerprint))
	if f.AllowInsecure {
		q.Set("insecure", "1")
	}
	applyExtra(q, f.Extra)
	u := url.URL{Scheme: "anytls", User: url.User(f.Password), Host: hostPort(f.Address, f.Port), Path: "/", RawQuery: q.Encode(), Fragment: f.Name}
	return u.String(), nil
}
