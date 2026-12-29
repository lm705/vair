package form

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"vair/internal/link"
)

const (
	uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	key  = "YNXtAzepDqRv9H52osJVDQnznT5AM11eCC3ESpwSt04="
	pbk  = "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc"
	pin  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func made(t *testing.T, f link.ConfigForm) string {
	t.Helper()
	f.Name, f.Address, f.Port = "a server", "example.com", 443
	raw, err := link.FormToURL(f)
	if err != nil {
		t.Fatalf("%+v: %v", f, err)
	}
	return raw
}

// samples are servers of every protocol, with something in every field of theirs.
func samples(t *testing.T) (out []string) {
	for _, network := range []link.ConfigForm{
		{Network: "tcp"}, {Network: "tcp", HeaderTypeKCP: "http", HeaderType: "http", Path: "/p", HostHeader: "h.example"},
		{Network: "ws", Path: "/p", HostHeader: "h.example"}, {Network: "httpupgrade", Path: "/p", HostHeader: "h.example"},
		{Network: "xhttp", Path: "/p", HostHeader: "h.example", GRPCMode: "auto", XHTTPExtra: `{"a":1}`},
		{Network: "grpc", ServiceName: "s", GRPCMode: "multi", Authority: "a.example"},
		{Network: "kcp", HeaderTypeKCP: "dtls", Seed: "s"}, {Network: "kcp", HeaderTypeKCP: "dns", HostHeader: "h.example"},
	} {
		for _, security := range []link.ConfigForm{
			{Security: "none"},
			{Security: "tls", SNI: "s.example", ALPN: "h2", Fingerprint: "chrome", AllowInsecure: true, PinnedCert: pin, VerifyCertName: "v.example"},
			{Security: "reality", SNI: "s.example", Fingerprint: "chrome", PublicKey: pbk, ShortID: "6ba85179e30d4fc2", SpiderX: "/x", Flow: "xtls-rprx-vision"},
		} {
			f := network
			f.Security, f.SNI, f.ALPN, f.Fingerprint, f.AllowInsecure = security.Security, security.SNI, security.ALPN, security.Fingerprint, security.AllowInsecure
			f.PinnedCert, f.VerifyCertName = security.PinnedCert, security.VerifyCertName
			vmess := f
			vmess.Protocol, vmess.UUID, vmess.Encryption, vmess.AlterID, vmess.XHTTPExtra = "vmess", uuid, "none", 4, ""
			f.FinalMask = `{"tcp":[{"type":"fragment"}]}`
			trojan := f
			trojan.Protocol, trojan.Password = "trojan", "secret"
			f.Protocol, f.UUID = "vless", uuid
			f.PublicKey, f.ShortID, f.SpiderX, f.Flow = security.PublicKey, security.ShortID, security.SpiderX, security.Flow
			out = append(out, made(t, f))
			if f.Security != "reality" {
				out = append(out, made(t, vmess), made(t, trojan))
			}
		}
	}
	for _, f := range []link.ConfigForm{
		{Protocol: "ss", Method: "aes-256-gcm", Password: "p", SSPlugin: "obfs-local;obfs=tls"},
		{Protocol: "hysteria2", Password: "p", SNI: "s.example", ALPN: "h3", AllowInsecure: true, PinSHA256: pin, UpMbps: "5", DownMbps: "50",
			PortHopping: "443-450", ObfsType: "salamander", ObfsPassword: "o"},
		{Protocol: "hysteria", Password: "p", SNI: "s.example", ALPN: "h3", AllowInsecure: true, UpMbps: "5", DownMbps: "50", PortHopping: "443-450", ObfsPassword: "o"},
		{Protocol: "tuic", UUID: uuid, Password: "p", SNI: "s.example", ALPN: "h3", AllowInsecure: true, CongestionControl: "bbr", UDPRelayMode: "quic"},
		{Protocol: "anytls", Password: "p", SNI: "s.example", ALPN: "h2", Fingerprint: "chrome", AllowInsecure: true},
		{Protocol: "wireguard", UUID: key, PeerPublicKey: key, PreSharedKey: key, Addresses: "10.0.0.2/32", Reserved: "1,2,3", MTU: 1300},
		{Protocol: "socks", UUID: "u", Password: "p"}, {Protocol: "http", UUID: "u", Password: "p", Security: "tls", SNI: "s.example", AllowInsecure: true},
		{Protocol: "json", JSON: `{"type":"trojan","server":"example.com","server_port":443,"password":"p","tls":{"enabled":true}}`},
	} {
		out = append(out, made(t, f))
	}
	return out
}

// Whatever a link has in it is in a field of the form, and is there afterwards. A
// field is of one name, and each is something of link.ConfigForm.
func TestTheFormShowsAllThatALinkHas(t *testing.T) {
	known := map[string]reflect.Kind{}
	for _, f := range reflect.VisibleFields(reflect.TypeFor[link.ConfigForm]()) {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		known[name] = f.Type.Kind()
	}
	kinds := map[string]reflect.Kind{Text: reflect.String, Lines: reflect.String, Choice: reflect.String, Number: reflect.Int, Switch: reflect.Bool}
	protocols := map[string]bool{}
	const drawn = "../../android/app/src/main/java/io/github/lm705/vair/ui/settings/Edit.kt"
	app, err := os.ReadFile(drawn)
	if err != nil {
		t.Log(err) // the source is there without the app
	}
	for _, raw := range samples(t) {
		f, err := Of(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		protocols[f.Protocol] = true
		shape := Draw(f)
		if shape.Problem != "" {
			t.Errorf("%s: %s", raw, shape.Problem)
		}
		shown := map[string]bool{"protocol": true}
		for _, g := range shape.Groups {
			if app != nil && !strings.Contains(string(app), `"`+g.Name+`" to `) {
				t.Errorf("the app has no name for the group %s", g.Name)
			}
			for _, x := range g.Fields {
				if app != nil && !strings.Contains(string(app), `"`+x.Name+`" to `) {
					t.Errorf("the app has no name for %s", x.Name)
				}
				if shown[x.Key] || x.Name == "" {
					t.Errorf("%s: %+v", raw, x)
				}
				shown[x.Key] = true
				if known[x.Key] != kinds[x.Kind] {
					t.Errorf("%s: %s is %s", raw, x.Key, known[x.Key])
				}
				if now := value(f, x.Key); (x.Kind == Choice) != (len(x.Options) > 0) || x.Kind == Choice && now != "" && !slices.Contains(x.Options, now) {
					t.Errorf("%s: %s is %q of %q", raw, x.Key, now, x.Options)
				}
			}
		}
		data, _ := json.Marshal(f)
		var has map[string]any
		_ = json.Unmarshal(data, &has)
		for name, v := range has {
			if !slices.Contains([]string{"none", "", "0"}, fmt.Sprint(v)) && !shown[name] {
				t.Errorf("%s: %s = %v is not shown", raw, name, v)
			}
		}
		back, err := Read(string(data))
		if err != nil {
			t.Fatal(err)
		}
		if again, err := Link(back); err != nil || !Same(raw, again) {
			t.Errorf("%s became %s %v", raw, again, err)
		}
	}
	if len(protocols) != 12 {
		t.Errorf("tried %v", protocols)
	}
}

func TestWhatIsWrongWithAForm(t *testing.T) {
	good := link.ConfigForm{Protocol: "vless", Address: "example.com", Port: 443, UUID: uuid, Network: "ws", Security: "tls"}
	for name, c := range map[string]struct {
		change           func(*link.ConfigForm)
		problem, useless string
	}{
		"nothing":            {func(*link.ConfigForm) {}, "", ""},
		"no address":         {func(f *link.ConfigForm) { f.Address = " " }, "address is required", ""},
		"half an address":    {func(f *link.ConfigForm) { f.Address = "192.0.2" }, "incomplete IP", ""},
		"no port":            {func(f *link.ConfigForm) { f.Port = 0 }, "port must be", ""},
		"no UUID":            {func(f *link.ConfigForm) { f.UUID = "" }, "UUID is required", ""},
		"a mask that is not": {func(f *link.ConfigForm) { f.FinalMask = "x" }, "JSON object", ""},
		"a short key": {func(f *link.ConfigForm) {
			*f = link.ConfigForm{Protocol: "wireguard", Address: "example.com", Port: 1, UUID: "x", PeerPublicKey: key, Addresses: "10.0.0.2/32"}
		}, "private key", ""},
		"a transport nobody has": {func(f *link.ConfigForm) { f.Network, f.Security = "quic", "none" }, "", "QUIC"},
	} {
		f := good
		c.change(&f)
		s := Draw(f)
		if !strings.Contains(s.Problem, c.problem) || (s.Problem == "") != (c.problem == "") || !strings.Contains(s.Useless, c.useless) || (s.Useless == "") != (c.useless == "") {
			t.Errorf("%s: %q %q", name, s.Problem, s.Useless)
		}
	}
	if s := Draw(link.ConfigForm{Protocol: "hysteria2", Address: "example.com", Port: 443, Password: "p", ObfsType: "new"}); !slices.Contains(s.Groups[3].Fields[0].Options, "new") {
		t.Errorf("a value not known is not among the options: %+v", s.Groups[3])
	}
}

func TestOneServerUnderTwoNames(t *testing.T) {
	a := made(t, link.ConfigForm{Protocol: "vmess", UUID: uuid, Network: "tcp"})
	f, _ := Of(a)
	f.Name = "another name"
	b, _ := Link(f)
	f.SNI, f.Security = "s.example", "tls"
	c, _ := Link(f)
	if a == b || !Same(a, b) || Same(b, c) || Same("nothing", "nothing") {
		t.Errorf("%t %t", Same(a, b), Same(b, c))
	}
}
