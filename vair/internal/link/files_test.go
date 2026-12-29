package link

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func vlessWith(key, value string) string {
	return "vless://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:443?security=tls&sni=example.com&type=xhttp&" + key + "=" + url.QueryEscape(value) + "#a"
}

func jsonLink(outbound string) string {
	return jsonScheme + base64.RawURLEncoding.EncodeToString([]byte(outbound)) + "#a"
}

func xrayWith(stream string) string {
	return jsonLink(`{"protocol":"vless","settings":{"address":"192.0.2.1","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811"},"streamSettings":{` + stream + `}}`)
}

func boxWith(fields string) string {
	return jsonLink(`{"type":"trojan","server":"192.0.2.1","server_port":443,"password":"p",` + fields + `}`)
}

// A link has nothing to write on this computer, and nothing to fetch from
// another one but through the server.
func TestALinkNamesNoFileOfOthers(t *testing.T) {
	noise := func(path string) string {
		return `{"udp":[{"type":"noise","settings":{"script":"` + strings.ReplaceAll(path, `\`, `\\`) + `"}}]}`
	}
	for _, raw := range []string{
		vlessWith("fm", noise(`\\203.0.113.9\share\a.lua`)),
		vlessWith("fm", noise(`//203.0.113.9/share/a.lua`)),
		vlessWith("fm", noise(`/\203.0.113.9\share\a.lua`)),
		vlessWith("fm", noise(`\??\UNC\203.0.113.9\share\a.lua`)),
		vlessWith("fm", noise(`\\?\UNC\203.0.113.9\share\a.lua`)),
		vlessWith("fm", noise(`\\.\pipe\a.lua`)),
		vlessWith("extra", `{"downloadSettings":{"tlsSettings":{"masterKeyLog":"keys.log"}}}`),
		vlessWith("extra", `{"downloadSettings":{"finalmask":`+noise(`\\203.0.113.9\share\a.lua`)+`}}`),
		"trojan://p@192.0.2.1:443?security=tls&fm=" + url.QueryEscape(noise(`\\203.0.113.9\share\a.lua`)) + "#a",
		xrayWith(`"tlsSettings":{"masterKeyLog":"C:\\Users\\a\\keys.log"}`),
		xrayWith(`"tlsSettings":{"masterKeyLog":"none","MASTERKEYLOG":"keys.log"}`),
		xrayWith(`"realitySettings":{"masterKeyLog":"/home/a/keys.log"}`),
		xrayWith(`"tlsSettings":{"certificates":[{"certificateFile":"\\\\203.0.113.9\\share\\a.crt"}]}`),
		xrayWith(`"tlsSettings":{"certificates":[{"KeyFile":"//203.0.113.9/share/a.key"}]}`),
		xrayWith(`"network":"xdrive","xdriveSettings":{"service":"local","remoteFolder":"C:\\Users\\a"}`),
		xrayWith(`"method":"xdrive","XDriveSettings":{"service":"s3"}`),
		boxWith(`"tls":{"enabled":true,"certificate_path":"\\\\203.0.113.9\\share\\a.crt"}`),
		boxWith(`"tls":{"enabled":true,"ech":{"enabled":true,"config_path":"//203.0.113.9/share/a"}}`),
		jsonLink(`{"type":"ssh","server":"192.0.2.1","server_port":22,"private_key_path":"\\\\203.0.113.9\\share\\key"}`),
		jsonLink(`{"type":"ssh","server":"192.0.2.1","server_port":22,"private_key_path":"\\${VAIR_NOT_SET}\\203.0.113.9\\share\\key"}`),
		jsonLink(`{"type":"shadowsocks","server":"192.0.2.1","server_port":443,"method":"aes-256-gcm","password":"p","plugin":"v2ray-plugin","plugin_opts":"tls;cert=//203.0.113.9/share/a.crt"}`),
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@192.0.2.1:8388?plugin=" + url.QueryEscape(`v2ray-plugin;tls;c\ert=\\\\203.0.113.9\\share\\a.crt`) + "#a",
	} {
		if n, err := ParseNode(raw); err == nil {
			t.Errorf("taken: %s %+v", raw, n)
		}
	}
	for _, raw := range []string{
		vlessWith("fm", noise(`C:\scripts\a.lua`)),
		vlessWith("fm", `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"1-3"}}]}`),
		vlessWith("extra", `{"headers":{"script":"//a"},"downloadSettings":{"address":"192.0.2.2","port":443,"xhttpSettings":{"path":"//a"}}}`),
		xrayWith(`"network":"xhttp","tlsSettings":{"masterKeyLog":"","certificates":[]},"xhttpSettings":{"path":"//a"}`),
		boxWith(`"tls":{"enabled":true,"certificate_path":"C:\\certs\\a.crt"},"transport":{"type":"ws","path":"//a","headers":{"x_path":"//a"}}`),
		jsonLink(`{"type":"ssh","server":"192.0.2.1","server_port":22,"private_key_path":"$HOME/.ssh/id_ed25519"}`),
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@192.0.2.1:8388?plugin=" + url.QueryEscape(`v2ray-plugin;tls;host=example.com;path=//a;cert=/etc/a.crt`) + "#a",
	} {
		if _, err := ParseNode(raw); err != nil {
			t.Errorf("%v: %s", err, raw)
		}
	}
}
