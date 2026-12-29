package engine

import (
	"net/netip"
	"testing"

	"vair/internal/enginecfg"
	"vair/mobile/internal/leaks"
	"vair/mobile/internal/server"
	"vair/mobile/internal/settings"

	"github.com/miekg/dns"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// The tunnel answers for the name of a search for leaks itself, whatever the
// settings of the DNS, and has only the one address for it.
func TestTheTunnelAnswersForItsName(t *testing.T) {
	const name = "abcdef.invalid"
	ss, hy := serversHere(t)
	for what, c := range map[string]struct {
		link string
		set  settings.Settings
	}{
		"xray": {ss, settings.Settings{}}, "sing-box": {hy, settings.Settings{}},
		"another DNS":        {ss, settings.Settings{TunnelDNS: "https://192.0.2.1/dns-query", IPv6: enginecfg.IPv6Tunnel}},
		"only what is asked": {hy, settings.Settings{Mode: settings.Selected}},
	} {
		n, err := server.Parse(c.link)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := connectWith(t, n, Wish{Settings: c.set.Full(), Name: name})
		if at := told(t, r, name); at != leaks.Answer {
			t.Errorf("%s: %s", what, at)
		}
		q, _ := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeAAAA).Pack()
		a := appOn(t, r, theResolver)
		a.out <- packet{buf.As(q), M.ParseSocksaddr(theResolver)}
		var m dns.Msg
		if err := m.Unpack((<-a.in).Bytes()); err != nil || len(m.Answer) != 0 || m.Rcode != dns.RcodeSuccess {
			t.Errorf("%s: %v %v", what, err, m)
		}
		r.Close()
	}
}

func TestWhatHasGoneAround(t *testing.T) {
	at := netip.MustParseAddrPort
	r := &Running{table: &table{all: map[int64]*entry{
		1: {Connection: Connection{Network: "tcp", From: at("172.19.0.1:4000"), To: at("192.0.2.1:443"), Direct: true}},
		2: {Connection: Connection{Network: "tcp", From: at("172.19.0.1:4001"), To: at("192.0.2.1:443")}},
		3: {Connection: Connection{Network: "udp", From: at("172.19.0.1:4002"), To: at("192.0.2.2:9"), Direct: true}},
		4: {Connection: Connection{Network: "udp", From: at("172.19.0.1:4002"), To: at("198.18.0.5:3478")}},
		5: {Connection: Connection{Network: "tcp", From: at("192.0.2.77:4003"), To: at("192.0.2.1:443"), Direct: true, Device: true}},
	}}}
	for _, c := range []struct {
		network, from, to string
		want              bool
	}{
		{"tcp", "172.19.0.1:4000", "192.0.2.1:443", true},
		{"tcp", "172.19.0.1:4001", "192.0.2.1:443", false},
		{"udp", "172.19.0.1:4000", "192.0.2.1:443", false},
		{"tcp", "172.19.0.1:4000", "192.0.2.1:80", false},
		{"udp", "0.0.0.0:4002", "198.18.0.5:3478", false}, // the port has written elsewhere too
		{"udp", "0.0.0.0:4002", "192.0.2.2:9", true},
		{"tcp", "192.0.2.77:4003", "192.0.2.1:443", false},
	} {
		if got := r.Direct(c.network, at(c.from), at(c.to)); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
