package report

import (
	"archive/zip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"vair/helper/api"
	"vair/internal/enginecfg"
	"vair/internal/leakcheck"
	"vair/internal/link"
	"vair/internal/logbuf"
)

// Public addresses become tokens, the same token each time; the machine's own
// (private, the tunnel's, loopback) and the log's timestamps stay as they are.
func TestReportMasksPublicAddresses(t *testing.T) {
	m := &reportMasker{tokens: map[string]string{}, hosts: strings.NewReplacer("vps.example.org", "‹server-1›")}
	in := "02:33:59.889 dial 93.184.216.34:443 from 192.168.1.130 via 172.19.0.1; again 93.184.216.34, 8.8.9.9, " +
		"[2a01:4f8:c17:1::1]:443, fdfe:dcba:9876::1, 127.0.0.1, vps.example.org; resolvers 8.8.8.8, 1.1.1.1, 2606:4700:4700::1111"
	out := m.text(in)
	for _, gone := range []string{"93.184.216.34", "8.8.9.9", "2a01:4f8:c17:1::1", "vps.example.org"} {
		if strings.Contains(out, gone) {
			t.Errorf("%s is still in %q", gone, out)
		}
	}
	// The public DNS services everyone may use say which service, not where
	// the person is.
	for _, kept := range []string{"02:33:59.889", "192.168.1.130", "172.19.0.1", "fdfe:dcba:9876::1", "127.0.0.1", "‹server-1›",
		"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !strings.Contains(out, kept) {
			t.Errorf("%s was changed in %q", kept, out)
		}
	}
	if strings.Count(out, "‹ip-1›") != 2 {
		t.Errorf("the same address got different tokens: %q", out)
	}
}

// The log names the address of every connection: a site's name becomes a token,
// the same one each time, unless it is Vair's own or a test site of the picker;
// files, versions and Go names are not hosts and stay; the home folder is
// written as such.
func TestReportMasksSites(t *testing.T) {
	m := &reportMasker{
		tokens: map[string]string{},
		hosts:  strings.NewReplacer(),
		keep:   map[string]bool{"www.gstatic.com": true, "discord.com": true},
		home:   []string{`C:\Users\Alice`},
	}
	in := "inbound connection to meduza.io:443; dns: exchanged meduza.io IN A; to www.gstatic.com/generate_204; " +
		"check discord.com; loaded lists/zapretgui/discord.txt and lua/vair.lua; xray.exe 26.3.27; bundle 2026.11.22-dev18; " +
		"core.StartDPIPick; saved " + `C:\users\alice\Desktop\vair-report.zip` + "; mail.private-host.lan"
	out := m.text(in)
	for _, gone := range []string{"meduza.io", "private-host.lan", `C:\users\alice`} {
		if strings.Contains(out, gone) {
			t.Errorf("%s is still in %q", gone, out)
		}
	}
	for _, kept := range []string{"www.gstatic.com", "discord.com", "discord.txt", "vair.lua", "xray.exe", "26.3.27", "2026.11.22-dev18", "core.StartDPIPick", `%USERPROFILE%\Desktop`} {
		if !strings.Contains(out, kept) {
			t.Errorf("%s was changed in %q", kept, out)
		}
	}
	if strings.Count(out, "‹site-1›") != 2 {
		t.Errorf("the same site got different tokens: %q", out)
	}
}

// Another account's home folder loses its name, however the path is written;
// the shared folders keep theirs.
func TestReportMasksOtherAccounts(t *testing.T) {
	m := &reportMasker{tokens: map[string]string{}, hosts: strings.NewReplacer(), keep: map[string]bool{}, home: []string{`C:\Users\Alice`}}
	in := `C:\Users\Bob Smith\AppData\Local\Happ\happ.exe; "C:\\Users\\carol\\x.json"; D:/users/dave/vpn; ` +
		`/home/erin/.config; C:\Users\Public\Desktop; C:\Users\Alice\Desktop`
	out := m.text(in)
	for _, gone := range []string{"Bob", "Smith", "carol", "dave", "erin", "Alice"} {
		if strings.Contains(out, gone) {
			t.Errorf("%s is still in %q", gone, out)
		}
	}
	for _, kept := range []string{`C:\Users\‹user›\AppData\Local\Happ\happ.exe`, `C:\\Users\\‹user›\\x.json`,
		`D:/users/‹user›/vpn`, `/home/‹user›/.config`, `C:\Users\Public\Desktop`, `%USERPROFILE%\Desktop`} {
		if !strings.Contains(out, kept) {
			t.Errorf("%s is not in %q", kept, out)
		}
	}
}

// A hosts file is counted; only an entry that names a host Vair uses is shown.
func TestReportHostsLines(t *testing.T) {
	out := reportHostsLines("# comment\n127.0.0.1 localhost\n0.0.0.0 tracker.example # ads\n0.0.0.0 www.gstatic.com\n\n", "https://www.gstatic.com/generate_204")
	if !strings.Contains(out, "3 entries") {
		t.Errorf("want 3 entries counted: %q", out)
	}
	if !strings.Contains(out, "0.0.0.0 www.gstatic.com") {
		t.Errorf("the entry for Vair's check host is not shown: %q", out)
	}
	if strings.Contains(out, "tracker.example") {
		t.Errorf("an entry of the user's own is shown: %q", out)
	}
}

// A process whose file cannot be read and that carries an engine's name is
// not called another client's outright.
func TestReportWhereAnUnreadableEngine(t *testing.T) {
	if w := reportWhere("", "sing-box.exe"); !strings.Contains(w, "may be this") {
		t.Errorf("reportWhere(sing-box) = %q", w)
	}
	if w := reportWhere("", "happd.exe"); strings.Contains(w, "may be this") {
		t.Errorf("reportWhere(happd) = %q", w)
	}
	if w := reportWhere(`C:\Program Files\Happ\happd.exe`, "happd.exe"); w != `C:\Program Files\Happ\happd.exe` {
		t.Errorf("reportWhere with a path = %q", w)
	}
}

// The collectors run on this machine and say something — read-only, all of
// them. -v shows what a report of this machine would hold (unmasked).
func TestReportCollectorsRun(t *testing.T) {
	for name, f := range map[string]func(Snapshot) string{"vair.txt": reportState, "system.txt": reportSystem, "network.txt": reportNetwork} {
		out := f(sampleSnapshot())
		if strings.TrimSpace(out) == "" && name != "system.txt" {
			t.Errorf("%s is empty", name)
		}
		if testing.Verbose() {
			t.Logf("── %s ──\n%s", name, out)
		}
	}
}

// A home network's unique-local prefix and link-local addresses are masked
// like a hardware address would be; Vair's and Tailscale's ranges are not.
func TestReportMasksNetworkIDs(t *testing.T) {
	m := &reportMasker{tokens: map[string]string{}, hosts: strings.NewReplacer(), keep: map[string]bool{}}
	out := m.text("dns fd99:838f:f55d::1 gw fe80::1a2b:3cff:fe4d:5e6f, fe80::1; tunnel fdfe:dcba:9876::1, ts fd7a:115c:a1e0::53; again fd99:838f:f55d::1")
	for _, gone := range []string{"fd99:838f:f55d::1", "fe80::1a2b:3cff:fe4d:5e6f"} {
		if strings.Contains(out, gone) {
			t.Errorf("%s is still in %q", gone, out)
		}
	}
	for _, kept := range []string{"fe80::1;", "fdfe:dcba:9876::1", "fd7a:115c:a1e0::53"} {
		if !strings.Contains(out, kept) {
			t.Errorf("%s was changed in %q", kept, out)
		}
	}
	if strings.Count(out, "‹ula-1›") != 2 || !strings.Contains(out, "‹ll6-1›") {
		t.Errorf("tokens: %q", out)
	}
}

// sampleSnapshot is a program with a session up.
func sampleSnapshot() Snapshot {
	return Snapshot{
		Version: "9.9.9", Build: "portable", Helper: "running", CheckURL: "https://www.gstatic.com/generate_204",
		Settings:   map[string]any{"socks_pass": "pw-1", "theme": "dark"},
		LogLines:   []logbuf.Line{{T: 1, Lvl: "info", Src: "xray", Msg: "dial vpn.example.net:443"}},
		Connection: Connection{Status: "connected", Mode: "tun", Name: "test", Error: "vpn.example.net does not answer"},
		Leak:       leakcheck.Result{Verdict: leakcheck.NotRun},
		DPI:        map[string]any{"sets": "1"}, Servers: []string{"vpn.example.net"},
		Configs: []EngineConfig{{Name: "singbox-tun", JSON: []byte(`{"outbounds":[{"type":"vless","server":"vpn.example.net","uuid":"pw-1"}]}`)}},
	}
}

// The whole report, written as the button writes it: every file is there, and
// the user's home folder appears in none of them under its real name.
func TestReportWritesTheZip(t *testing.T) {
	oldSvc, oldChecks := reportServiceFn, reportChecksFn
	reportChecksFn = func(Snapshot) string { return "Checked at …\n" }
	reportServiceFn = func() (*api.Diagnostics, string) {
		return &api.Diagnostics{Log: []string{"starting (protocol 8)"}, LogLeftOut: 2,
			WFP: &api.WFPInventory{Sublayers: []api.WFPSublayer{{Name: "Vair kill-switch", Weight: 0xffff, Filters: 3, BlocksOut: 2}}}}, ""
	}
	t.Cleanup(func() { reportServiceFn, reportChecksFn = oldSvc, oldChecks })

	path, err := Write(t.TempDir(), Input{Note: "the tunnel starts and carries nothing", WithLog: true, Checks: true}, sampleSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	home, _ := os.UserHomeDir()
	got := map[string]bool{}
	for _, f := range zr.File {
		got[f.Name] = true
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		for _, gone := range []string{"vpn.example.net", "pw-1"} {
			if strings.Contains(string(b), gone) {
				t.Errorf("%s holds %s", f.Name, gone)
			}
		}
		if f.Name == "vair.log" && !strings.Contains(string(b), "dial ‹server-1›:443") {
			t.Errorf("the log of this launch is not in it: %s", b)
		}
		if home != "" && strings.Contains(strings.ToLower(string(b)), strings.ToLower(home)) {
			t.Errorf("%s names the home folder %s", f.Name, home)
		}
	}
	for _, want := range []string{"report.txt", "vair.txt", "system.txt", "network.txt", "settings.json", "session.json", "dpi.json", "vair.log", "helper.log", "checks.txt", "engines/last-singbox-tun.json"} {
		if !got[want] {
			t.Errorf("%s is missing from the report (has %v)", want, got)
		}
	}
}

// What follows a host is hidden unless the host is Vair's own or the path is
// everyone's: subscription tokens, a private DNS account, a local panel's key.
func TestReportMasksURLPaths(t *testing.T) {
	m := &reportMasker{tokens: map[string]string{}, hosts: strings.NewReplacer(), keep: reportKeptHosts()}
	in := "sub https://sub.example.com/api/v1/client/subscribe?token=Zx81kQ dns https://dns.nextdns.io/ab12cd " +
		"panel http://127.0.0.1:19876/?key=s3cr3t local http://localhost:19876/?key=s3cr3t " +
		"doh https://dns.example.net/dns-query probe https://1.1.1.1/cdn-cgi/trace update https://github.com/lm705/vair/releases/latest"
	out := m.text(in)
	for _, gone := range []string{"Zx81kQ", "subscribe", "ab12cd", "s3cr3t"} {
		if strings.Contains(out, gone) {
			t.Errorf("%s is still in %q", gone, out)
		}
	}
	for _, kept := range []string{"/dns-query", "1.1.1.1/cdn-cgi/trace", "github.com/lm705/vair/releases/latest"} {
		if !strings.Contains(out, kept) {
			t.Errorf("%s was changed in %q", kept, out)
		}
	}
}

// An engine config keeps its shape and its routing, and loses every key to
// the user's servers — whatever the field is called.
func TestRedactConfigHidesCredentials(t *testing.T) {
	raw := `{
	  "inbounds": [{"type": "mixed", "tag": "in", "listen_port": 2080, "users": [{"username": "u", "password": "localpass"}]},
	               {"type": "tun", "address": ["172.19.0.1/30"], "auto_route": true, "stack": "mixed"}],
	  "outbounds": [
	    {"type": "vless", "tag": "proxy", "server": "203.0.113.7", "server_port": 443, "uuid": "1b671a64-40d5-491e-99b0-da01ff1f3341", "flow": "xtls-rprx-vision",
	     "tls": {"enabled": true, "server_name": "www.example.com", "utls": {"enabled": true, "fingerprint": "chrome"},
	             "reality": {"enabled": true, "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", "short_id": "0123abcd"}},
	     "transport": {"type": "ws", "path": "/s3cretpath", "headers": {"Host": "cdn.example.com"}}},
	    {"type": "shadowsocks", "tag": "ss", "server": "198.51.100.9", "server_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "sspass"},
	    {"type": "hysteria2", "tag": "hy", "server": "198.51.100.10", "server_port": 443, "obfs": {"type": "salamander", "password": "obfspass"}, "newfield": "newsecret"},
	    {"protocol": "vless", "tag": "x", "settings": {"address": "203.0.113.8", "port": 443, "id": "2b671a64-40d5-491e-99b0-da01ff1f3341", "flow": "xtls-rprx-vision", "encryption": "none"},
	     "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"fingerprint": "chrome", "serverName": "www.example.org", "publicKey": "kNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", "shortId": "9876fedc", "spiderX": "/x"}}}
	  ],
	  "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.66.66.2/32"], "private_key": "cNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI+T4E7RoLJS0=",
	                 "peers": [{"address": "203.0.113.11", "port": 51820, "public_key": "dNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI+T4E7RoLJS0=", "pre_shared_key": "eNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI+T4E7RoLJS0="}]}],
	  "dns": {"servers": [{"type": "https", "tag": "remote", "server": "dns.nextdns.io", "path": "/ab12cd"}, {"type": "https", "tag": "cf", "server": "1.1.1.1", "path": "/dns-query"}]},
	  "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090", "secret": "clashsecret"}},
	  "route": {"rules": [{"domain_suffix": ["example.com"], "outbound": "proxy"}], "final": "proxy"}
	}`
	doc, err := redactConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(doc)
	out := string(b)
	for _, gone := range []string{"localpass", "1b671a64", "2b671a64", "jNXHt1", "kNXHt1", "cNXHt1", "dNXHt1", "eNXHt1", "0123abcd", "9876fedc",
		"s3cretpath", "cdn.example.com", "sspass", "obfspass", "newsecret", "10.66.66.2", "ab12cd", "clashsecret"} {
		if strings.Contains(out, gone) {
			t.Errorf("%s survived: %s", gone, out)
		}
	}
	for _, kept := range []string{`"type":"vless"`, `"server":"203.0.113.7"`, `"fingerprint":"chrome"`, `"flow":"xtls-rprx-vision"`, `"method":"2022-blake3-aes-128-gcm"`,
		`"auto_route":true`, `"/dns-query"`, `"final":"proxy"`, `"security":"reality"`, `"address":"203.0.113.8"`, `"port":51820`} {
		if !strings.Contains(out, kept) {
			t.Errorf("%s was lost: %s", kept, out)
		}
	}
}

// The config a pinned Hysteria2 link ends in is in the report without the
// link's secrets.
func TestTheConfigOfAPinnedLinkIsHidden(t *testing.T) {
	const pin = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	n, err := link.ParseNode("hysteria2://hy-pass@192.0.2.1:443?sni=a.example.com&obfs=salamander&obfs-password=obfs-pass&pinSHA256=" + pin)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal((&enginecfg.Options{}).XrayTest(n, 18888))
	if err != nil || !strings.Contains(string(raw), pin) {
		t.Fatalf("the config has no pin in it: %v %s", err, raw)
	}
	shown, err := redactConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(shown)
	for _, gone := range []string{pin, "hy-pass", "obfs-pass"} {
		if strings.Contains(string(out), gone) {
			t.Errorf("%s survived: %s", gone, out)
		}
	}
}

// A FakeIP is named: it says sing-box answered.
func TestDescribeAddrsNamesFakeIP(t *testing.T) {
	d := describeAddrs([]netip.Addr{netip.MustParseAddr("198.18.0.7"), netip.MustParseAddr("142.250.74.3")})
	if !strings.Contains(d, "1 IPv4") || !strings.Contains(d, "FakeIP 198.18.0.7") {
		t.Errorf("describe: %q", d)
	}
}

// The checks against a local server: the system's path answers, step by
// step, and the clock is read from the answer.
func TestReportOneCheckAndClock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", time.Now().Add(-45*time.Second).UTC().Format(http.TimeFormat))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	line, date := reportOneCheck(&http.Transport{}, false, srv.URL+"/generate_204")
	if !strings.Contains(line, "HTTP 204") || !strings.Contains(line, "connected to") || date == "" {
		t.Fatalf("line %q date %q", line, date)
	}
	if c := reportClock(date); !strings.Contains(c, "ahead of") || !strings.Contains(c, "more than 30 s") {
		t.Errorf("clock: %q", c)
	}
}
