package validate

import (
	"encoding/json"
	"strings"
	"testing"
)

// with is a configuration that passes, with more members beside the tunnel.
func with(more string) string {
	return `{"inbounds":[{"type":"tun","interface_name":"vair0"}],` + more + `}`
}

func outbound(o string) string { return with(`"outbounds":[` + o + `]`) }

// sing-box takes a field's name in any letter case and merges equal ones, so a
// document may say one thing to a check that reads it as a map and another to
// the engine. Every one of these made the engine do what it was not to.
func TestRefusesWhatSingBoxWouldReadDifferently(t *testing.T) {
	const tun = `{"type":"tun","interface_name":"vair0"}`
	for name, cfg := range map[string]string{
		"another letter case":                with(`"log":{"Output":"/etc/cron.d/x"}`),
		"another letter case at the top":     `{"Log":{"output":"/etc/cron.d/x"},"inbounds":[` + tun + `]}`,
		"a letter that folds to a plain one": with(`"route":{"rule_\u017fet":[{"type":"local","path":"/etc/shadow"}]}`),
		"a Kelvin sign for a k":              outbound(`{"type":"trojan","tls":{"\u212aey_path":"/etc/shadow"}}`),
		"the same block twice":               with(`"log":{"output":"/etc/cron.d/x"},"log":{"level":"warn"}`),
		"the inbounds twice":                 `{"inbounds":[{"type":"mixed","listen_port":80}],"inbounds":[` + tun + `]}`,
		"a port twice":                       `{"inbounds":[` + tun + `,{"type":"mixed","listen_port":80,"listen_port":8080}]}`,
		"a port twice in two cases":          `{"inbounds":[` + tun + `,{"type":"mixed","listen_port":8080,"Listen_Port":80}]}`,
		"an interface twice":                 `{"inbounds":[{"type":"tun","interface_name":"eth0","interface_name":"vair0"}]}`,
		"an escaped spelling twice":          `{"inbounds":[{"type":"tun","interface_name":"vair0","\u0069nterface_name":"eth0"}]}`,
		"a field behind a header":            outbound(`{"type":"http","headers":{"tls":{"certificate_path":"/etc/shadow"}}}`),
		"a list for an object":               `{"inbounds":{"type":"tun","interface_name":"vair0"}}`,
		"text after the document":            with(`"log":{}`) + `{"log":{"output":"/x"}}`,
		"a comment":                          with(`"log":{} /* x */`),
		"a list of documents":                `[` + with(`"log":{}`) + `]`,
		"nothing but brackets":               with(`"route":{"rules":` + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + `}`),
	} {
		if _, err := Config([]byte(cfg), opt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// What reaches past the network from a place that is otherwise the user's own.
func TestRefusesFilesProgramsAndNamespaces(t *testing.T) {
	const tun = `{"type":"tun","interface_name":"vair0"}`
	for name, cfg := range map[string]string{
		"a program to run":                outbound(`{"type":"tor","executable_path":"/bin/sh"}`),
		"a program from PATH":             outbound(`{"type":"tor","extra_args":["-f","/etc/shadow"]}`),
		"an outbound of an unknown type":  outbound(`{"type":"new-thing"}`),
		"an outbound without a type":      outbound(`{"server":"192.0.2.1"}`),
		"a network namespace":             outbound(`{"type":"direct","netns":"/proc/1/ns/net"}`),
		"a private key file":              outbound(`{"type":"ssh","private_key_path":"/root/.ssh/id_ed25519"}`),
		"key files in a list":             outbound(`{"type":"trojan","tls":{"client_certificate_path":["/etc/shadow"]}}`),
		"a certificate for the SS plugin": outbound(`{"type":"shadowsocks","plugin":"v2ray-plugin","plugin_opts":"tls;cert=/etc/shadow"}`),
		"the same with a backslash":       outbound(`{"type":"shadowsocks","plugin":"v2ray-plugin","plugin_opts":"tls;c\\ert=/etc/shadow"}`),
		"a certificate directory": `{"inbounds":[` + tun + `,{"type":"http","listen_port":8080,
			"tls":{"enabled":true,"acme":{"domain":["example.com"],"data_directory":"/etc"}}}]}`,
		"the system proxy":            `{"inbounds":[` + tun + `,{"type":"mixed","listen_port":8080,"set_system_proxy":true}]}`,
		"a port as text":              `{"inbounds":[` + tun + `,{"type":"mixed","listen_port":"80"}]}`,
		"a port past the last":        `{"inbounds":[` + tun + `,{"type":"mixed","listen_port":65616}]}`,
		"a tunnel field not ours":     `{"inbounds":[{"type":"tun","interface_name":"vair0","include_interface":["eth0"]}]}`,
		"a hosts file":                with(`"dns":{"servers":[{"type":"hosts","tag":"h","path":"/etc/shadow"}]}`),
		"hosts files in a list":       with(`"dns":{"servers":[{"type":"hosts","tag":"h","path":["/etc/shadow"]}]}`),
		"a DNS server of the system":  with(`"dns":{"servers":[{"type":"tailscale","tag":"h"}]}`),
		"a DNS server without a type": with(`"dns":{"servers":[{"address":"https://192.0.2.1/dns-query"}]}`),
		"a geo database":              with(`"route":{"geoip":{"path":"/etc/cron.d/x"}}`),
		"a remote rule set":           with(`"route":{"rule_set":[{"type":"remote","tag":"r","url":"https://example.com/r.srs"}]}`),
		"an interface of the system":  with(`"endpoints":[{"type":"wireguard","system":true,"name":"eth9"}]`),
		"a listening endpoint":        with(`"endpoints":[{"type":"wireguard","listen_port":53}]`),
		"a time server":               with(`"ntp":{"enabled":true,"write_to_system":true}`),
		"a service":                   with(`"services":[{"type":"ssm-api","listen_port":8080}]`),
	} {
		if _, err := Config([]byte(cfg), opt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// What a user's own JSON outbound may hold passes: the path of a URL is not a
// file, and a header may be spelled any way.
func TestAcceptsOutboundsOfTheUsersOwn(t *testing.T) {
	for name, cfg := range map[string]string{
		"a WebSocket path":           outbound(`{"type":"vless","server":"192.0.2.1","transport":{"type":"ws","path":"/ws","headers":{"Host":"example.com","X-Path":["a","b"]}}}`),
		"an HTTP proxy's path":       outbound(`{"type":"http","server":"192.0.2.1","path":"/proxy","headers":{"User-Agent":"x"}}`),
		"SSH with a key in the text": outbound(`{"type":"ssh","server":"192.0.2.1","private_key":"-----BEGIN…"}`),
		"a Shadowsocks plugin":       outbound(`{"type":"shadowsocks","plugin":"v2ray-plugin","plugin_opts":"tls;host=cert.example.com;path=/cert"}`),
		"hosts by name":              with(`"dns":{"servers":[{"type":"hosts","tag":"h","predefined":{"NAS.example":["192.0.2.5"],"nas.example":"192.0.2.5"}}]}`),
		"DoH over HTTP/3":            with(`"dns":{"servers":[{"type":"h3","tag":"d","server":"192.0.2.1","path":"/dns-query"}]}`),
	} {
		if _, err := Config([]byte(cfg), opt); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

// What is run is what was checked, not what was sent.
func TestReturnsTheDocumentItChecked(t *testing.T) {
	out, err := Config([]byte(good), opt)
	if err != nil {
		t.Fatal(err)
	}
	var sent, back interface{}
	if json.Unmarshal([]byte(good), &sent) != nil || json.Unmarshal(out, &back) != nil {
		t.Fatal("not JSON")
	}
	a, _ := json.Marshal(sent)
	b, _ := json.Marshal(back)
	if string(a) != string(b) {
		t.Errorf("the document changed:\n%s\n%s", a, b)
	}
	if again, err := Config(out, opt); err != nil || string(again) != string(out) {
		t.Errorf("checking it again gives something else: %v", err)
	}
}
