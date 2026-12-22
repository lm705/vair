package link

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Hysteria2 is a QUIC/HTTP-3 based protocol. sing-box runs it, except for a
// link that pins the server's certificate: only xray can check that. URL grammar:
//
//   hysteria2://auth@host:port?obfs=salamander&obfs-password=...&sni=...
//              &insecure=1&pinSHA256=...&ech=...&alpn=h3#name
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
	PinSHA256    string // SHA-256 of the server's certificate (pinSHA256=), without separators
	ECH          string // ech= — echConfigList, base64
	Ports        string // port hopping (mport=, ports= or the address itself): "20000-30000,443"
	UpMbps       int    // the line's speed (up=, down=): Brutal at this rate instead of BBR; 0 = not given
	DownMbps     int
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
	base, name := SplitFragment(raw)
	base, hop := splitMultiPort(base)
	u, err := url.Parse(base)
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
	p.Name = name
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	q := parseQuery(u.RawQuery)
	get := func(k string) string { return q.Get(k) }
	p.SNI = get("sni")
	p.ALPN = get("alpn")
	// insecure / allowInsecure, "1" or "true" — all seen in the wild.
	p.Insecure = get("insecure") == "1" || get("insecure") == "true" ||
		get("allowInsecure") == "1" || get("allowInsecure") == "true"
	p.ObfsType = get("obfs")
	p.ObfsPassword = FirstNonEmpty(get("obfs-password"), get("obfsParam"))
	p.PinSHA256 = hysteriaPin(get("pinSHA256"))
	p.ECH = strings.ReplaceAll(strings.TrimSpace(get("ech")), " ", "+")
	p.UpMbps = hysteriaMbps(FirstNonEmpty(get("up"), get("upmbps")), 0)
	p.DownMbps = hysteriaMbps(FirstNonEmpty(get("down"), get("downmbps")), 0)
	p.Ports = strings.TrimSpace(FirstNonEmpty(get("mport"), get("ports"), hop))
	return p, nil
}

// hysteriaPin writes a pin the one way both engines and DedupKey read it:
// Hysteria itself takes it in either case, with colons or dashes between the
// bytes or with none.
func hysteriaPin(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", "-", "").Replace(strings.TrimSpace(s)))
}

// ValidECHConfig reports whether s is an echConfigList in base64, the only form
// of ech= Hysteria2's links have.
func ValidECHConfig(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) > 2 && int(b[0])<<8|int(b[1]) == len(b)-2
}

// splitMultiPort takes port hopping out of the address, where Hysteria's own
// link scheme writes it (host:443,20000-30000): the link with the first port
// alone, and the whole list. A link with one port is returned as it is.
func splitMultiPort(base string) (single, ports string) {
	start := strings.Index(base, "://") + len("://")
	end := len(base)
	if i := strings.IndexAny(base[start:], "/?"); i >= 0 {
		end = start + i
	}
	colon := strings.LastIndexByte(base[start:end], ':')
	if colon < 0 {
		return base, ""
	}
	colon += start
	ports = base[colon+1 : end]
	i := strings.IndexAny(ports, ",-")
	if i <= 0 || strings.Trim(ports, "0123456789,-") != "" {
		return base, ""
	}
	return base[:colon+1] + ports[:i] + base[end:], ports
}
