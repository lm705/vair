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

	// Hand-parse the URL instead of relying on net/url. Real-world trojan
	// passwords routinely contain characters that break url.Parse: '#'
	// (taken as fragment delimiter), '<', '[', "'", '?' etc. Example:
	//   trojan://8r<[9'l6hAO#8ZQi@host:port?...#@Name
	// url.Parse on that string mis-locates the fragment and the userinfo,
	// and the whole config gets rejected. We carve up the string by hand
	// using the known grammar:  PASSWORD @ HOST [: PORT] [? QUERY] [# NAME]
	body := raw[len("trojan://"):]

	// 1) Fragment (name). If a '?' exists, the real fragment starts at the
	//    first '#' AFTER the '?', so '#' embedded in the password is safe.
	//    Without a '?', fall back to the last '#' as the fragment delimiter.
	var fragment string
	if qIdx := strings.Index(body, "?"); qIdx >= 0 {
		if h := strings.Index(body[qIdx:], "#"); h >= 0 {
			fragment = body[qIdx+h+1:]
			body = body[:qIdx+h]
		}
	} else if h := strings.LastIndex(body, "#"); h >= 0 {
		fragment = body[h+1:]
		body = body[:h]
	}

	// 2) Query string.
	var rawQuery string
	if qIdx := strings.Index(body, "?"); qIdx >= 0 {
		rawQuery = body[qIdx+1:]
		body = body[:qIdx]
	}

	// 3) PASSWORD @ HOST[:PORT]. The host cannot contain '@', so the LAST
	//    '@' bounds the password — any '@' inside the password is fine.
	atIdx := strings.LastIndex(body, "@")
	if atIdx < 0 {
		return nil, fmt.Errorf("missing '@' in trojan URL")
	}
	password := body[:atIdx]
	hostport := body[atIdx+1:]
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

	// 4) host:port (with IPv6-in-brackets support via net.SplitHostPort).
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

	// 5) Query parameters. ParseQuery tolerates un-encoded values.
	q, _ := url.ParseQuery(rawQuery)

	// 6) Visible name from the fragment (percent-decoded if applicable).
	name := fragment
	if dec, err := url.PathUnescape(name); err == nil {
		name = dec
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
	p.StreamParams = parseStreamQuery(q, "tls")
	return p, nil
}
