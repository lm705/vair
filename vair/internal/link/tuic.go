package link

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// TUIC v5 is a QUIC-based protocol handled by sing-box (xray-core has no
// TUIC outbound). De-facto URL grammar:
//
//   tuic://uuid:password@host:port?congestion_control=bbr
//          &udp_relay_mode=native&alpn=h3&sni=...&allow_insecure=1#name
//
// Unlike Trojan/Hysteria2 the userinfo is a real `uuid:password` pair, so
// the std-lib splits it for us: u.User.Username() → uuid, Password() →
// password. TUIC always runs over TLS, so Security is hard-coded "tls" and
// Network "quic" for the UI.

type TuicParams struct {
	Raw               string
	UUID              string
	Password          string
	Host              string
	Port              int
	Name              string
	SNI               string
	ALPN              string // comma-separated; sing-box REQUIRES non-empty — defaulted to h3 at build time
	Insecure          bool
	CongestionControl string // e.g. "bbr"; empty = sing-box default (cubic)
	UDPRelayMode      string // "native" | "quic"; empty = sing-box default
	Network           string // UI display: always "quic"
	Security          string // UI display: always "tls"
}

func parseTuic(raw string) (*TuicParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "tuic://") {
		return nil, fmt.Errorf("not a tuic URL")
	}
	base, name := SplitFragment(raw)
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &TuicParams{Raw: raw, Network: "quic", Security: "tls"}
	if u.User != nil {
		p.UUID = u.User.Username()
		if pw, has := u.User.Password(); has {
			p.Password = pw
		}
	}
	if p.UUID == "" {
		return nil, fmt.Errorf("empty uuid")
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
	q := parseQuery(u.RawQuery)
	get := func(k string) string { return q.Get(k) }
	p.SNI = get("sni")
	p.ALPN = get("alpn")
	p.Insecure = get("allow_insecure") == "1" || get("allow_insecure") == "true" ||
		get("insecure") == "1" || get("insecure") == "true" ||
		get("allowInsecure") == "1" || get("allowInsecure") == "true"
	p.CongestionControl = get("congestion_control")
	p.UDPRelayMode = get("udp_relay_mode")
	return p, nil
}
