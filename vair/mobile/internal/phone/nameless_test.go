package phone

import "testing"

func TestNameless(t *testing.T) {
	for in, want := range map[string]string{
		"dns: exchange failed for site.example.com. IN A: io: read/write on closed pipe":                                 "dns: exchange failed for (name) IN A: io: read/write on closed pipe",
		"open connection to 198.51.100.7:443 using outbound/direct[direct]: dial tcp 198.51.100.7:443: no route to host": "open connection to (address):443 using outbound/direct[direct]: dial tcp (address):443: no route to host",
		"dial tcp [2001:db8::1]:443: i/o timeout, fe80::1%wlan0":                                                         "dial tcp (address):443: i/o timeout, (address)",
		"failed to process tcp:www.xn--e1aybc.example:443 > EOF":                                                         "failed to process tcp:(name):443 > EOF",
		"пример.рф не найден: нет ответа. Повтор через 5 с":                                                              "(name) не найден: нет ответа. Повтор через 5 с",
		"xray 26.12.22, sing-box 1.14.11":                                                                                "xray 26.12.22, sing-box 1.14.11",
		"PTR 9.100.51.198.in-addr.arpa":                                                                                  "PTR (name)",
		"common/errors: The feature Shadowsocks (with no Forward Secrecy, etc.) is deprecated.":                          "common/errors: The feature Shadowsocks (with no Forward Secrecy, etc.) is deprecated.",
		"none of the servers answers; the next try is in 10s":                                                            "none of the servers answers; the next try is in 10s",
	} {
		if got := Nameless(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}
