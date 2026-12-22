package link

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// TrojanParams holds parsed parameters of a `trojan://` URL.
//
// URL grammar (de-facto, no RFC): trojan://password@host:port?security=tls&sni=...&type=ws&path=...&host=...&alpn=...&fp=...&allowInsecure=0#name
//   - The password sits in the URL userinfo (no username component).
//   - `security` defaults to `tls` (Trojan is TLS-only by design — running it
//     over plain TCP defeats its purpose), unlike VLESS which defaults to `none`.
//   - `type` (network) defaults to `tcp`. WS/gRPC/h2 variants exist in xray
//     and reuse the same streamSettings as VLESS.
//   - REALITY is technically supported by xray for Trojan but extremely rare
//     in the wild; we still parse `pbk`/`sid`/`spx` for symmetry.
type TrojanParams struct {
	StreamParams
	Raw      string
	Password string
	Host     string
	Port     int
	Name     string
}

func parseTrojan(raw string) (*TrojanParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "trojan://") {
		return nil, fmt.Errorf("not a trojan URL")
	}

	// Taken apart by hand, not by net/url: a trojan password is met with "#",
	// "?", "<", "[" and "'" in it, as in 8r<[9'l6hAO#8ZQi@host:port?…#Name,
	// and url.Parse then puts the name and the password in the wrong place.
	base, name := SplitFragment(raw)
	body := base[len("trojan://"):]
	password, hostport, rawQuery, ok := splitAuthority(body)
	if !ok {
		// No port after the host, or something glued to it: the query starts
		// at the first "?", the password ends at the last "@".
		body, rawQuery, _ = strings.Cut(body, "?")
		at := strings.LastIndex(body, "@")
		if at < 0 {
			return nil, fmt.Errorf("missing '@' in trojan URL")
		}
		password, hostport = body[:at], body[at+1:]
	}
	if password == "" {
		return nil, fmt.Errorf("empty password")
	}
	// Decode percent-escapes if the URL was RFC-encoded; otherwise keep raw.
	if dec, err := url.PathUnescape(password); err == nil {
		password = dec
	}

	// Some real-world trojan URLs include a stray "/" or even a real path
	// after host:port (e.g. trojan://pw@host:2086/?type=ws...). The path
	// segment isn't meaningful for trojan transport — strip it before
	// splitting host:port, otherwise we'd hand net.SplitHostPort a port
	// like "2086/" and strconv.Atoi would fail with "invalid syntax".
	if slashIdx := strings.Index(hostport, "/"); slashIdx >= 0 {
		hostport = hostport[:slashIdx]
	}

	// host:port (with IPv6-in-brackets support via net.SplitHostPort).
	host, portStr, hpErr := net.SplitHostPort(hostport)
	if hpErr != nil {
		host = hostport
		portStr = ""
	}
	if host == "" {
		return nil, fmt.Errorf("empty host")
	}
	port := 443
	if portStr != "" {
		n, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("bad port: %w", err)
		}
		port = n
	}

	p := &TrojanParams{
		Raw:      raw,
		Password: password,
		Host:     host,
		Port:     port,
		Name:     name,
	}
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	// Trojan defaults to TLS (its whole reason for existing). Only override
	// if the URL explicitly says otherwise.
	p.StreamParams = parseStreamQuery(parseQuery(rawQuery), "tls")
	return p, nil
}
