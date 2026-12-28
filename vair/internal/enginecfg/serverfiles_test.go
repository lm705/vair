package enginecfg

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"vair/internal/link"
)

// With the server in files the configuration is the same for any server, and
// says otherwise what it says without them.
func TestATunnelWithTheServerInFiles(t *testing.T) {
	vision := mustNode(t, "vless://"+e26UUID+"@192.0.2.7:443?security=reality&pbk=iWiQ0JyYhl_yzWSbIh4L4wOiiXBOhNVMhWmgtDvF1jo&sni=example.com&type=tcp&flow=xtls-rprx-vision")
	plain := mustNode(t, "trojan://pw@192.0.2.8:443?security=tls&sni=example.com&type=tcp")
	dir := t.TempDir()
	for _, mode := range []string{"proxy_all", "bypass_countries", "only_blocked", "only_blocked_cn", "only_selected"} {
		build := func(n *link.Node, files string) map[string]interface{} {
			s := &Session{
				Mode: mode, Order: []string{"direct", "proxy", "block"}, Direct: []string{"direct.example"},
				StaticHosts: map[string]string{"a.example": "192.0.2.1", "b.example": "192.0.2.2", "c.example": "192.0.2.3"},
				Options:     Options{RemoteDNS: "https://1.1.1.1/dns-query"},
				DirectDNS:   "77.88.8.8", MTU: 1500, Stack: "gvisor", AllowLAN: true, ServerFiles: files, LeakProtection: true,
			}
			return s.HybridTUN([]*link.Node{n}, "vair-1", 10001)
		}
		one, two := build(plain, dir), build(mustNode(t, "trojan://pw@192.0.2.9:443?security=tls&sni=example.com&type=tcp"), dir)
		if a, b := e26ToJSON(one), e26ToJSON(two); a != b || strings.Contains(a, "192.0.2.8") {
			t.Errorf("%s: another server, another configuration", mode)
		}
		if !HasServerFiles(one) || HasServerFiles(build(plain, "")) {
			t.Errorf("%s: HasServerFiles", mode)
		}
		if a, b := RemoteDNSHost(one), RemoteDNSHost(build(vision, "")); a != "1.1.1.1" || a != b {
			t.Errorf("%s: names are asked at %q and %q", mode, a, b)
		}
		// Put back what the files stand for, and it is the usual one.
		usual, inFiles := build(vision, ""), build(vision, dir)
		route := inFiles["route"].(map[string]interface{})
		rules := route["rules"].([]interface{})
		for i, raw := range rules {
			r := raw.(map[string]interface{})
			if r["rule_set"] == serversTag {
				rules[i] = map[string]interface{}{"ip_cidr": []string{"192.0.2.7/32"}, "outbound": r["outbound"]}
			}
			if parts, _ := r["rules"].([]interface{}); len(parts) > 0 {
				r = parts[0].(map[string]interface{})
			}
			if r["rule_set"] == noUDPTag {
				delete(r, "rule_set")
				r["network"], r["port"] = "udp", 443
			}
		}
		if got, want := e26ToJSON(rules), e26ToJSON(usual["route"].(map[string]interface{})["rules"]); got != want {
			t.Errorf("%s:\n got %s\nwant %s", mode, got, want)
		}
	}
}

func TestTheFilesOfAServer(t *testing.T) {
	vision := mustNode(t, "vless://"+e26UUID+"@192.0.2.7:443?security=tls&sni=example.com&type=tcp&flow=xtls-rprx-vision")
	plain := mustNode(t, "trojan://pw@192.0.2.8:443?security=tls&sni=example.com&type=tcp")
	const none = `{"rules":[],"version":3}`
	for _, c := range []struct {
		addrs []string
		nodes []*link.Node
		want  []string
	}{
		{[]string{"192.0.2.7", "192.0.2.8", "server.example"}, []*link.Node{plain},
			[]string{`{"rules":[{"ip_cidr":["192.0.2.7/32","192.0.2.8/32"]}],"version":3}`, none}},
		{[]string{"2001:db8::7"}, []*link.Node{vision},
			[]string{`{"rules":[{"ip_cidr":["2001:db8::7/128"]}],"version":3}`, `{"rules":[{"network":"udp","port":443}],"version":3}`}},
		{nil, []*link.Node{plain}, []string{none, none}},
	} {
		files := ServerFiles(c.addrs, c.nodes)
		var got []string
		for _, name := range ServerFileNames() {
			got = append(got, string(files[name]))
		}
		if len(files) != 2 || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: %v, want %v", c.addrs, got, c.want)
		}
	}
}

// The real sing-box takes such a configuration, with rules in the files and
// without any.
func TestSingboxTakesTheServerFiles(t *testing.T) {
	bin := ""
	for _, p := range []string{"../../bin/sing-box.exe", "../../bin/sing-box"} {
		if _, err := os.Stat(p); err == nil {
			bin = p
		}
	}
	if bin == "" {
		t.Skip("no sing-box beside the built app")
	}
	vision := mustNode(t, "vless://"+e26UUID+"@192.0.2.7:443?security=tls&sni=example.com&type=tcp&flow=xtls-rprx-vision")
	dir := t.TempDir()
	for _, addrs := range [][]string{nil, {"192.0.2.7"}} {
		for name, data := range ServerFiles(addrs, []*link.Node{vision}) {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s := &Session{Mode: "proxy_all", Options: Options{RemoteDNS: "https://1.1.1.1/dns-query"}, DirectDNS: "77.88.8.8", MTU: 1500, Stack: "gvisor", ServerFiles: dir}
		cfg := filepath.Join(dir, "config.json")
		if err := os.WriteFile(cfg, []byte(e26ToJSON(s.HybridTUN([]*link.Node{vision}, "vair-1", 10001))), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "check", "--disable-color", "-c", cfg).CombinedOutput(); err != nil {
			t.Errorf("%v: %v\n%s", addrs, err, out)
		}
	}
}
