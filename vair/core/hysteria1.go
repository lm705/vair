package core

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Hysteria v1 — the first Hysteria protocol, QUIC with its own congestion
// control, still common in free lists and Clash subscriptions. sing-box runs
// it ("hysteria"); xray does not.
//
// The share link, as v1.hysteria.network/docs/uri-scheme/ defines it:
//
//	hysteria://host:port?protocol=udp&auth=…&peer=…&insecure=1&upmbps=100&downmbps=100&alpn=hysteria&obfs=xplus&obfsParam=…#name
//
// upmbps and downmbps are required by the scheme and by sing-box (the speeds
// are what the protocol sends at, not a limit); protocol is udp, wechat-video
// or faketcp, and sing-box has only udp. Also read, as other producers write
// them: the auth in the userinfo, sni= for peer=, mport= for a port-hopping
// range.

type HysteriaParams struct {
	Raw      string
	Auth     string
	Host     string
	Port     int
	Name     string
	SNI      string
	ALPN     string // comma-separated; "hysteria" when empty
	Insecure bool
	UpMbps   int
	DownMbps int
	Obfs     string // the xplus obfuscation password (obfsParam)
	Protocol string // udp (the default) | wechat-video | faketcp
	Ports    string // port hopping: "20000-30000,443"
	Network  string // UI display: always "quic"
	Security string // UI display: always "tls"
}

// Speeds for a link that leaves them out. The scheme requires them and sing-box
// refuses to start without them; a link without them is still a server
// someone published, and these are low enough not to flood a slow line.
const (
	hysteriaDefaultUp   = 10
	hysteriaDefaultDown = 50
)

func parseHysteria(raw string) (*HysteriaParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "hysteria://") {
		return nil, fmt.Errorf("not a hysteria URL")
	}
	base, name := splitFragment(raw)
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &HysteriaParams{Raw: raw, Network: "quic", Security: "tls"}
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
	p.Auth = firstNonEmpty(q.Get("auth"), q.Get("auth_str"))
	if p.Auth == "" && u.User != nil {
		p.Auth = u.User.Username()
		if pw, has := u.User.Password(); has {
			p.Auth += ":" + pw
		}
	}
	p.SNI = firstNonEmpty(get("peer"), get("sni"))
	p.ALPN = get("alpn")
	switch strings.ToLower(get("insecure")) {
	case "1", "true":
		p.Insecure = true
	}
	p.UpMbps = hysteriaMbps(firstNonEmpty(get("upmbps"), get("up")), hysteriaDefaultUp)
	p.DownMbps = hysteriaMbps(firstNonEmpty(get("downmbps"), get("down")), hysteriaDefaultDown)
	p.Obfs = firstNonEmpty(q.Get("obfsParam"), q.Get("obfs-password"))
	p.Protocol = strings.ToLower(get("protocol"))
	if p.Protocol == "" {
		p.Protocol = "udp"
	}
	p.Ports = firstNonEmpty(get("mport"), get("ports"))
	return p, nil
}

// hysteriaMbps reads a speed ("100", "100 Mbps", "1 Gbps") as whole Mbps, or
// def when there is none.
func hysteriaMbps(s string, def int) int {
	if n, err := strconv.Atoi(clashMbps(s)); err == nil && n > 0 {
		return n
	}
	return def
}

// hysteriaProtocolUnsupported is why a Hysteria v1 link over faketcp or
// wechat-video is refused. A fixed phrase: the window translates it.
const hysteriaProtocolUnsupported = "sing-box runs Hysteria v1 over UDP only, not faketcp or wechat-video"

func singboxOutboundHysteria(p *HysteriaParams) map[string]interface{} {
	if p == nil || p.Protocol != "udp" {
		return nil
	}
	alpn := splitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"hysteria"} // v1's own default
	}
	// No uTLS: the handshake is QUIC's own, as for Hysteria2.
	tls := map[string]interface{}{"enabled": true, "alpn": alpn}
	if sni := firstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	if p.Insecure {
		tls["insecure"] = true
	}
	out := map[string]interface{}{
		"type":        "hysteria",
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
		"up_mbps":     p.UpMbps,
		"down_mbps":   p.DownMbps,
		"tls":         tls,
	}
	if p.Auth != "" {
		out["auth_str"] = p.Auth
	}
	if p.Obfs != "" {
		out["obfs"] = p.Obfs
	}
	if ports := singboxServerPorts(p.Ports); len(ports) > 0 {
		out["server_ports"] = ports
	}
	return out
}

// singboxServerPorts turns a port-hopping list as links write it
// ("20000-30000,443") into sing-box's server_ports (["20000:30000",
// "443:443"] — sing-box takes ranges only). Nil for nothing usable; an entry
// that is not a port or a range of ports is left out.
func singboxServerPorts(spec string) []string {
	var out []string
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, ok := strings.Cut(strings.ReplaceAll(part, ":", "-"), "-")
		if !ok {
			hi = lo
		}
		a, errA := strconv.Atoi(strings.TrimSpace(lo))
		b, errB := strconv.Atoi(strings.TrimSpace(hi))
		if errA != nil || errB != nil || a < 1 || b > 65535 || a > b {
			continue
		}
		out = append(out, fmt.Sprintf("%d:%d", a, b))
	}
	return out
}

// serializeHysteria1 writes the form as a hysteria:// (v1) link.
func serializeHysteria1(f ConfigForm) (string, error) {
	q := url.Values{}
	setNonEmpty(q, "auth", f.Password)
	setNonEmpty(q, "peer", strings.TrimSpace(f.SNI))
	setNonEmpty(q, "alpn", strings.TrimSpace(f.ALPN))
	q.Set("upmbps", strconv.Itoa(hysteriaMbps(f.UpMbps, hysteriaDefaultUp)))
	q.Set("downmbps", strconv.Itoa(hysteriaMbps(f.DownMbps, hysteriaDefaultDown)))
	if pw := f.ObfsPassword; pw != "" {
		q.Set("obfs", "xplus")
		q.Set("obfsParam", pw)
	}
	setNonEmpty(q, "mport", strings.TrimSpace(f.PortHopping))
	if f.AllowInsecure {
		q.Set("insecure", "1")
	}
	applyExtra(q, f.Extra)
	u := url.URL{Scheme: "hysteria", Host: hostPort(f.Address, f.Port), RawQuery: q.Encode(), Fragment: f.Name}
	return u.String(), nil
}
