package enginecfg

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"
)

// Every way a DNS server is written: the port and the way it is asked are kept,
// an IPv6 address is read whole, and what cannot be asked is not taken.
func TestParseDNSServer(t *testing.T) {
	for in, want := range map[string]DNSServer{
		"9.9.9.9":                          {Type: "udp", Host: "9.9.9.9"},
		" 192.168.1.5:5353 ":               {Type: "udp", Host: "192.168.1.5", Port: 5353},
		"9.9.9.9:53":                       {Type: "udp", Host: "9.9.9.9"},
		"2620:fe::fe":                      {Type: "udp", Host: "2620:fe::fe"},
		"[2620:fe::fe]":                    {Type: "udp", Host: "2620:fe::fe"},
		"[2620:fe::fe]:5353":               {Type: "udp", Host: "2620:fe::fe", Port: 5353},
		"dns.google":                       {Type: "udp", Host: "dns.google"},
		"https://1.1.1.1/dns-query":        {Type: "https", Host: "1.1.1.1", Path: "/dns-query"},
		"https://dns.example.com:8443/abc": {Type: "https", Host: "dns.example.com", Port: 8443, Path: "/abc"},
		"https://[2606:4700:4700::1111]/":  {Type: "https", Host: "2606:4700:4700::1111", Path: "/dns-query"},
		"h3://dns.google/dns-query":        {Type: "h3", Host: "dns.google", Path: "/dns-query"},
		"tls://1.1.1.1:853":                {Type: "tls", Host: "1.1.1.1"},
		"TLS://dns.google:8853":            {Type: "tls", Host: "dns.google", Port: 8853},
		"tcp://9.9.9.9":                    {Type: "tcp", Host: "9.9.9.9"},
		"quic://dns.example.com":           {Type: "quic", Host: "dns.example.com"},
	} {
		if got, ok := ParseDNSServer(in); !ok || got != want {
			t.Errorf("%q: %+v %v, want %+v", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "https://", "sdns://AQcAAAAAAAAA", "9.9.9.9:0", "9.9.9.9:99999", "a b", "https://2620:fe::fe/dns-query"} {
		if got, ok := ParseDNSServer(in); ok {
			t.Errorf("%q was read as %+v", in, got)
		}
	}
}

func TestDNSServersAsTheEnginesGetThem(t *testing.T) {
	type m = map[string]interface{}
	for in, want := range map[string]struct{ direct, remote m }{
		"192.168.1.5:5353": {
			m{"tag": "dns-direct", "type": "udp", "server": "192.168.1.5", "server_port": 5353},
			m{"tag": "dns-remote", "type": "udp", "server": "192.168.1.5", "server_port": 5353, "detour": "proxy"}},
		"https://9.9.9.9:8443/x": {
			m{"tag": "dns-direct", "type": "https", "server": "9.9.9.9", "server_port": 8443, "path": "/x"},
			m{"tag": "dns-remote", "type": "https", "server": "9.9.9.9", "server_port": 8443, "path": "/x", "detour": "proxy"}},
		// A name has to be looked up first: not for the direct server, whose own
		// job that is, and fine for the one behind the tunnel.
		"tls://dns.google:853": {
			m{"tag": "dns-direct", "type": "udp", "server": DefaultDirectDNS},
			m{"tag": "dns-remote", "type": "tls", "server": "dns.google", "detour": "proxy"}},
		"sdns://AQcAAAAAAAAA": {
			m{"tag": "dns-direct", "type": "udp", "server": DefaultDirectDNS},
			m{"tag": "dns-remote", "type": "https", "server": "1.1.1.1", "path": "/dns-query", "detour": "proxy"}},
	} {
		s := &Session{Options: Options{RemoteDNS: in}, DirectDNS: in}
		if got := s.directDNSServer(); !reflect.DeepEqual(got, want.direct) {
			t.Errorf("direct %q: %v, want %v", in, got, want.direct)
		}
		if got := s.remoteDNSServer(); !reflect.DeepEqual(got, want.remote) {
			t.Errorf("remote %q: %v, want %v", in, got, want.remote)
		}
	}
	for in, want := range map[string]interface{}{
		"8.8.8.8":                   "8.8.8.8",
		"2620:fe::fe":               "2620:fe::fe",
		"[2620:fe::fe]:5353":        m{"address": "2620:fe::fe", "port": 5353},
		"https://9.9.9.9/dns-query": "https+local://9.9.9.9:443/dns-query",
		"dns.google":                DefaultDirectDNS,
	} {
		if got := (&Session{DirectDNS: in}).xrayDirectDNS(); !reflect.DeepEqual(got, []interface{}{want}) {
			t.Errorf("xray %q: %v, want %v", in, got, want)
		}
	}
	if got := PlainDNSAddress("bootstrap", "https://[2620:fe::fe]/dns-query", "9.9.9.9", IPv6Tunnel); got != "2620:fe::fe" {
		t.Errorf("bootstrap over IPv6: %q", got)
	}
}

// The DNS fields of the interface tell a server the program can use from one it
// cannot (frontend/src/dns.ts), and both have to say the same: its own test
// reads the same table.
func TestDNSFieldsAgreeWithTheInterface(t *testing.T) {
	raw, err := os.ReadFile("testdata/dnsfields.json")
	if err != nil {
		t.Fatal(err)
	}
	var table map[string][]string
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for v, want := range table {
		got := []string{}
		if addr, _, _, _ := BypassDoH(v, IPv6Tunnel); addr != bypassDoHPresets[""] {
			got = append(got, "doh")
		}
		if DirectDNS(v, IPv6Tunnel).Host != DefaultDirectDNS {
			got = append(got, "direct")
		}
		if _, ok := ParseDNSServer(v); ok {
			got = append(got, "remote")
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: can be used for %v, want %v", v, got, want)
		}
	}
}
