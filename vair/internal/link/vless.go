package link

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type VlessParams struct {
	StreamParams
	Raw  string
	UUID string
	Host string
	Port int
	Name string
	Flow string
	// Encryption is VLESS Encryption (encryption=mlkem768x25519plus.…), or
	// "none"/"" for none. A link with real encryption may run without TLS even
	// to a public address — on xray only: sing-box does not implement it.
	Encryption string
}

// HasEncryption reports whether the link uses VLESS Encryption.
func (p *VlessParams) HasEncryption() bool {
	return p != nil && p.Encryption != "" && !strings.EqualFold(p.Encryption, "none")
}

func parseVless(raw string) (*VlessParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "vless://") {
		return nil, fmt.Errorf("not a vless URL")
	}
	base, name := SplitFragment(raw)
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &VlessParams{Raw: raw}
	p.UUID = u.User.Username()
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
	p.StreamParams = parseStreamQuery(q, "none")
	p.Flow = q.Get("flow")
	p.Encryption = strings.TrimSpace(q.Get("encryption"))
	return p, nil
}
