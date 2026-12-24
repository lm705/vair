package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// What the window promises to hide is hidden however it is written.
func TestMaskingHoldsHoweverItIsWritten(t *testing.T) {
	m := newReportMasker([]string{"vpn.example.net", "пример.рф", "sub.example.sh"})
	for _, c := range []struct{ in, gone string }{
		{"dial VPN.Example.Net:443", "Example"},
		{"dial cdn.vpn.example.net", "cdn"},
		{"host=x_vpn.example.net;", "example"},
		{"a visit to Museum.Org", "useum"},
		{"a visit to MUSEUM.COM", "MUSEUM"},
		{"open Forum.Weird.Xyzrare", "Forum"},
		{"server пример.рф, сайт Музей.РФ", "ример"},
		{"сайт Музей.РФ", "узей"},
		{"to xn--e1afmkfd.xn--p1ai:443", "e1afmkfd"},
		{"point.md opened", "point"},
		{"see https://point.md/", "point"},
		{"tcp:site_name.example.com_443", "site_name"},
		{"host example.com-tun", "example"},
		{"example.com.: no answer", "example"},
		{"sub example.com/api/T0ken?x=1", "T0ken"},
		{"panel example.com:2053/T0ken/", "T0ken"},
		{"panel 93.184.216.34:2053/T0ken/", "T0ken"},
		{"http_proxy=http://user:p@ss@93.184.216.34:80", "ss@"},
		{"http_proxy=http://user:p@ss@93.184.216.34:80", "user"},
		{"https://ivan:qwerty@site.com/x", "qwerty"},
		{"mail ivan.petrov@site.com", "petrov"},
		{"list user1:qwerty@10.0.0.5:1080", "qwerty"},
		{"link vless://1b671a64-40d5-491e-99b0-da01ff1f3341@203.0.113.9:443?pbk=KEY#name", "1b671a64"},
		{"link vless://1b671a64-40d5-491e-99b0-da01ff1f3341@203.0.113.9:443?pbk=KEY#name", "KEY"},
		{`{"l":"trojan://pw@h.example.com:443?a=1\u0026pbk=KEY\u0026sid=77"}`, "KEY"},
		{"ss://YWVzLTEyOC1nY206cGFzcw@192.0.2.3:8388 failed", "YWVz"},
		{"vmess://eyJhZGQiOiIxLjIuMy40In0= failed", "eyJ"},
		{`{"u":"https://h.example.com/sub?a=1\u0026token=T0ken"}`, "T0ken"},
		{"route 2a02:1234:5678::/48 dev eth0", "5678"},
		{"route fd12:3456:789a::/48 dev eth0", "3456"},
		{"ip6_2a02:1234:5678::1_x", "5678"},
		{"dial 2a02:1234::5678: refused", "5678"},
		{"ip4_93.184.216.34_x", "184"},
		{"IP 93.184.216.34.443 > x", "184"},
		{`"regexp:.*\\.example\\.com$"`, "example"},
		{`"rules_json":"[{\"domain\":[\"keyword:sitename\",\"regexp:.*\\\\.ex\\\\.com\"]}]"`, "sitename"},
		{`"rules_json":"[{\"domain\":[\"keyword:sitename\",\"regexp:.*\\\\.ex\\\\.com\"]}]"`, ".ex"},
		{"match[0] domain_keyword=[sitename other] => direct", "sitename"},
		{"+0500 2026-12-23 02:47:31 INFO started", "0500"},
		{`"at": "2026-12-23T02:47:31.123+05:00"`, "05:00"},
	} {
		if out := m.text(c.in); strings.Contains(out, c.gone) {
			t.Errorf("%q\n     left %q in %q", c.in, c.gone, out)
		}
	}
	if a, b := m.text("VPN.example.NET"), m.text("vpn.example.net"); a != b || !strings.Contains(a, "server") {
		t.Errorf("one server, two tokens: %q %q", a, b)
	}
}

// What a diagnosis reads stays as it is.
func TestMaskingLeavesTheRest(t *testing.T) {
	m := newReportMasker([]string{"vpn.example.net"})
	for _, s := range []string{
		"net.OpError in core.StartDPIPick, Microsoft.Windows.Shell", "Vair.EXE 3.2.0, WinDivert64.sys, vair-report-2026.zip",
		`C:\Program Files\Vair\engines\xray.exe`, "/usr/share/vair/post.sh", "vair-helper.service, network-online.target",
		"routes ::/0 via fe80::1, 2000::/3, 8000::/1, fe80::/64, ff02::16", "kernel 6.8.0-44-generic x86_64", "std::bad_alloc, vair::Tunnel",
		"socks5://127.0.0.1:10808", "at 02:47:31, 2026-12-23 02:47:31.123 [info] x", "github.com/sagernet/sing@v0.7.1/common/x.go:55",
		"192.168.1.1/24, 172.19.0.1/30, v1.13.0.1", "Работает.Потом нет", "user@1000.service", "https://1.1.1.1/dns-query",
	} {
		if out := m.text(s); out != s {
			t.Errorf("%q\n     became %q", s, out)
		}
	}
}

// The JSON files stay JSON, whatever the settings hold.
func TestMaskedJSONIsStillJSON(t *testing.T) {
	m := newReportMasker(nil)
	b, _ := json.MarshalIndent(map[string]any{
		"a": "line\nexample.com\texample.org <b>museum.com</b> & \"museum.net\"",
		"b": `[{"domain":["regexp:.*\\.example\\.com","keyword:abc\\"]}]`,
		"c": `C:\new.folder\Users\x\museum.com`, "d": "https://u:p@h.example.com/x?a=1&b=2\\",
		"e": "vless://id@h.example.com:443?a=1&b=<2>#name one",
	}, "", "  ")
	out := m.text(string(b))
	if !json.Valid([]byte(out)) {
		t.Errorf("no longer JSON: %s", out)
	}
	for _, gone := range []string{"example", "museum", "abc", "u:p"} {
		if strings.Contains(out, gone) {
			t.Errorf("%s is still in %s", gone, out)
		}
	}
}

// The lists of sites lose the entries that name a site by a word.
func TestWordsInSiteListsAreHidden(t *testing.T) {
	got := redactedSettings(map[string]any{
		"direct_domains": []string{"sitename", "ru", "geosite:category-ru", "keep.example.com"},
		"dpi_domains":    []string{"otherword"}, "bg_image": `D:\\Pictures\\me and Ann.jpg`, "theme": "dark",
	})
	doc, err := redactConfig([]byte(`{"route":{"rules":[{"domain_keyword":["sitename"],"domain_regex":"otherword"},{"domain":["sitename","full:x.example.com"]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal([]any{got, doc})
	for _, gone := range []string{"sitename", "otherword", "Ann"} {
		if strings.Contains(string(b), gone) {
			t.Errorf("%s survived: %s", gone, b)
		}
	}
	for _, kept := range []string{`"ru"`, "geosite:category-ru", `"dark"`} {
		if !strings.Contains(string(b), kept) {
			t.Errorf("%s was lost: %s", kept, b)
		}
	}
}

// Nothing in the report says which time zone its times are in.
func TestMomentsAreLocalTime(t *testing.T) {
	at := time.Date(2026, 12, 23, 2, 47, 31, 0, time.Local)
	b, _ := json.Marshal(localTimes(map[string]any{"status": map[string]any{"since": at.Unix(), "port": 1766440051}, "list": []any{map[string]any{"at": at.UnixMilli()}}}))
	if got := string(b); strings.Count(got, `"2026-12-23 02:47:31"`) != 2 || !strings.Contains(got, `"port":1766440051`) {
		t.Errorf("%s", got)
	}
}
