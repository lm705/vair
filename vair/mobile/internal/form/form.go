// Package form is a server as the user edits it: which fields it has, by its
// protocol and by what is in them already. The app draws them and gives them names
// in the user's language. The links are read and written by the desktop program's
// own link.ConfigForm.
package form

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"vair/internal/link"
	"vair/mobile/internal/server"
)

// Kinds of a field.
const (
	Text   = "text"
	Number = "number"
	Choice = "choice" // one of Options, of which "" is what the engine takes by itself
	Switch = "switch"
	Lines  = "lines" // a text of many lines
)

// Field is one thing to fill in.
type Field struct {
	Key     string   `json:"key"`  // of link.ConfigForm, in JSON
	Name    string   `json:"name"` // what it is here: some keys are of one thing or another
	Kind    string   `json:"kind"`
	Options []string `json:"options,omitempty"`
	Example string   `json:"example,omitempty"`
}

// Group is the fields that belong together.
type Group struct {
	Name   string  `json:"name"`
	Fields []Field `json:"fields"`
}

// Groups, in the order they are shown in.
const (
	Basic     = "basic"
	Transport = "transport"
	Security  = "security"
	Protocol  = "protocol"
	Speed     = "speed"
	Obfs      = "obfs"
)

// Shape is a form as the app draws it.
type Shape struct {
	Groups  []Group `json:"groups"`
	Problem string  `json:"problem,omitempty"` // why it is no server yet
	Useless string  `json:"useless,omitempty"` // why no engine takes the server that it is
}

// Of is the form of a server.
func Of(raw string) (link.ConfigForm, error) {
	n, err := link.ParseNode(raw)
	if err != nil {
		return link.ConfigForm{}, err
	}
	return link.ConfigToForm(n), nil
}

// Read is a form as the app gives it back.
func Read(text string) (f link.ConfigForm, err error) {
	return f, json.Unmarshal([]byte(text), &f)
}

// Fields is Draw for the app: both in JSON.
func Fields(filled string) (string, error) {
	f, err := Read(filled)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(Draw(f))
	return string(out), err
}

// Link is the server of a form.
func Link(f link.ConfigForm) (string, error) {
	raw, err := link.FormToURL(f)
	if err != nil {
		return "", err
	}
	if _, err := link.ParseNode(raw); err != nil {
		return "", err // a key of a wrong length, say
	}
	return raw, nil
}

// Same says whether two links are one server but for the name.
func Same(a, b string) bool {
	x, err := Of(a)
	y, err2 := Of(b)
	x.Name, y.Name = "", ""
	return errors.Join(err, err2) == nil && reflect.DeepEqual(x, y)
}

// Draw is the fields of a form as it is filled in now, and what is wrong with it.
func Draw(f link.ConfigForm) Shape {
	s := Shape{Groups: groups(f)}
	for _, g := range s.Groups {
		for i := range g.Fields {
			if x := &g.Fields[i]; x.Kind == Choice {
				// Nothing in it is the first of them, unless they have that too.
				if now := value(f, x.Key); now != "" && !slices.Contains(x.Options, now) {
					x.Options = append(slices.Clone(x.Options), now) // of a link that says something else
				}
			}
		}
	}
	raw, err := Link(f)
	if err != nil {
		s.Problem = err.Error()
	} else if _, err := server.Parse(raw); err != nil {
		s.Useless = err.Error()
	}
	return s
}

// value is what a field of a form has in it.
func value(f link.ConfigForm, key string) string {
	v := reflect.ValueOf(f)
	for i := range v.NumField() {
		if name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ","); name == key {
			return fmt.Sprint(v.Field(i).Interface())
		}
	}
	return ""
}

var (
	fingerprints = []string{"", "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
	ciphers      = []string{
		"aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305", "chacha20-poly1305", "xchacha20-ietf-poly1305", "xchacha20-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
		"aes-192-gcm", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
		"rc4-md5", "chacha20-ietf", "xchacha20", "none",
	}
)

func text(key, example string) Field { return Field{Key: key, Name: key, Kind: Text, Example: example} }
func number(key string) Field        { return Field{Key: key, Name: key, Kind: Number} }
func yes(key string) Field           { return Field{Key: key, Name: key, Kind: Switch} }
func choice(key string, options ...string) Field {
	return Field{Key: key, Name: key, Kind: Choice, Options: options}
}

// as is the field under another name.
func (x Field) as(name string) Field { x.Name = name; return x }

func (g *Group) add(fields ...Field) { g.Fields = append(g.Fields, fields...) }

// when adds the fields if it is so, and says whether it is.
func (g *Group) when(so bool, fields ...Field) bool {
	if so {
		g.add(fields...)
	}
	return so
}

// groups are the fields the desktop program has for the protocol (ConfigModal.tsx).
func groups(f link.ConfigForm) []Group {
	basic := Group{Name: Basic, Fields: []Field{text("name", "")}}
	if f.Protocol == "json" {
		basic.add(Field{Key: "json", Name: "json", Kind: Lines, Example: `{ "protocol": "vless", "settings": { … } }`})
		return []Group{basic}
	}
	basic.add(text("address", "example.com"), number("port"))
	out := []Group{}
	switch f.Protocol {
	case "vless":
		basic.add(text("uuid", ""))
		out = append(out, transport(f), streamSecurity(f))
	case "vmess":
		basic.add(text("uuid", ""))
		out = append(out, transport(f), streamSecurity(f), Group{Protocol, []Field{
			choice("encryption", "auto", "none", "aes-128-gcm", "chacha20-poly1305"), number("alter_id"),
		}})
	case "trojan":
		basic.add(text("password", ""))
		out = append(out, transport(f), streamSecurity(f))
	case "ss":
		basic.add(text("password", ""), choice("method", ciphers...), text("ss_plugin", "obfs-local;obfs=tls;obfs-host=example.com"))
	case "hysteria2":
		basic.add(text("password", ""))
		hide := Group{Name: Obfs, Fields: []Field{choice("obfs_type", "", "salamander", "gecko")}}
		hide.when(f.ObfsType != "", text("obfs_password", ""))
		out = append(out, Group{Security, []Field{
			text("sni", "example.com"), text("alpn", "h3"), yes("allow_insecure"), text("pin_sha256", ""), text("ech", ""),
		}}, Group{Speed, []Field{text("up_mbps", "50"), text("down_mbps", "200"), text("port_hopping", "443-450")}}, hide)
	case "hysteria":
		basic.add(text("password", ""))
		out = append(out, Group{Security, []Field{text("sni", "example.com"), text("alpn", "h3"), yes("allow_insecure")}},
			Group{Speed, []Field{text("up_mbps", "10"), text("down_mbps", "50"), text("port_hopping", "443-450")}},
			Group{Obfs, []Field{text("obfs_password", "")}})
	case "tuic":
		basic.add(text("uuid", ""), text("password", ""))
		out = append(out, Group{Security, []Field{text("sni", "example.com"), text("alpn", "h3"), yes("allow_insecure")}},
			Group{Protocol, []Field{choice("congestion_control", "", "bbr", "cubic", "new_reno"), choice("udp_relay_mode", "", "native", "quic")}})
	case "anytls":
		basic.add(text("password", ""))
		out = append(out, Group{Security, []Field{
			text("sni", "example.com"), text("alpn", "h2,http/1.1"), choice("fingerprint", fingerprints...), yes("allow_insecure"),
		}})
	case "wireguard":
		basic.add(text("uuid", "").as("private_key"), text("peer_public_key", ""), text("pre_shared_key", ""), text("addresses", "172.16.0.2/32"),
			number("mtu"), text("reserved", "1,2,3"))
	case "socks", "http":
		basic.add(text("uuid", "").as("user_name"), text("password", ""))
		security := Group{Name: Security, Fields: []Field{choice("security", "none", "tls")}}
		security.when(f.Security == "tls", text("sni", "example.com"), yes("allow_insecure"))
		out = append(out, security)
	}
	return append([]Group{basic}, out...)
}

// transport is what the protocol is carried in.
func transport(f link.ConfigForm) Group {
	vmess := f.Protocol == "vmess" // which keeps some things in places of its own
	g := Group{Name: Transport, Fields: []Field{choice("network", "tcp", "ws", "grpc", "http", "httpupgrade", "xhttp", "kcp", "quic")}}
	host, path := text("host_header", "cdn.example.com"), text("path", "/path")
	switch link.StreamNetwork(cmp.Or(f.Network, "tcp")) {
	case "tcp":
		key, now := "header_type_kcp", f.HeaderTypeKCP
		if vmess {
			key, now = "header_type", f.HeaderType
		}
		g.add(choice(key, "none", "http").as("header_type"))
		g.when(now == "http", path, host)
	case "ws", "http", "httpupgrade":
		g.add(path, host)
	case "xhttp":
		g.add(path, host, choice("grpc_mode", "", "auto", "packet-up", "stream-up", "stream-one").as("xhttp_mode"))
		g.when(!vmess, text("xhttp_extra", `{"xPaddingBytes":"100-1000"}`))
	case "grpc":
		g.add(text("service_name", ""), choice("grpc_mode", "", "gun", "multi"), text("authority", "example.com"))
	case "kcp":
		g.add(choice("header_type_kcp", "none", "srtp", "utp", "wechat-video", "dtls", "wireguard", "dns"), text("seed", ""))
		g.when(f.HeaderTypeKCP == "dns", text("host_header", "example.com").as("kcp_domain"))
	}
	g.when(!vmess, text("final_mask", `{"tcp":[{"type":"fragment"}]}`))
	return g
}

// streamSecurity is what encrypts a protocol that has a transport.
func streamSecurity(f link.ConfigForm) Group {
	kinds := []string{"none", "tls"}
	if f.Protocol == "vless" {
		kinds = append(kinds, "reality")
	}
	g := Group{Name: Security, Fields: []Field{choice("security", kinds...)}}
	is := cmp.Or(f.Security, "none")
	g.when(is != "none", text("sni", "example.com"), text("alpn", "h2,http/1.1"), choice("fingerprint", fingerprints...))
	if g.when(is == "tls", yes("allow_insecure"), text("pinned_cert", ""), text("verify_cert_name", "example.com")) {
		g.when(f.Protocol != "vmess", text("ech", ""))
	}
	g.when(is == "reality", text("public_key", ""), text("short_id", ""), text("spider_x", "/"), text("mldsa65_verify", ""))
	if f.Protocol == "vless" {
		g.when(is != "none", choice("flow", "", "xtls-rprx-vision", "xtls-rprx-vision-udp443"))
		g.add(text("vless_encryption", "none"))
	}
	return g
}
