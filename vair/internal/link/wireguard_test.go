package link

import (
	"net/url"
	"strings"
	"testing"
)

// A bare address means one address, not a network. sing-box wants the mask
// spelled out, and a tunnel whose interface has the wrong prefix comes up and
// carries nothing.
func TestBareAddressGetsItsMask(t *testing.T) {
	raw := "wg://" + wgPriv + "@1.2.3.4:51820?publickey=" + wgPub + "&address=10.0.0.2,fd00::2"
	n, err := ParseNode(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := n.WireGuard.Addresses
	if len(got) != 2 || got[0] != "10.0.0.2/32" || got[1] != "fd00::2/128" {
		t.Errorf("addresses = %v, want /32 and /128", got)
	}
}

func TestParseWireGuardLink(t *testing.T) {
	raw := "wireguard://" + wgPriv + "@engage.cloudflareclient.com:2408" +
		"?publickey=" + wgPub + "&address=172.16.0.2/32,fd01::5/128&reserved=1,2,3&mtu=1280#WARP"

	n, err := ParseNode(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if n.Kind != KindWireGuard {
		t.Fatalf("kind = %q, want wireguard", n.Kind)
	}
	p := n.WireGuard
	if p.Host != "engage.cloudflareclient.com" || p.Port != 2408 {
		t.Errorf("endpoint = %s:%d", p.Host, p.Port)
	}
	if p.PrivateKey != wgPriv || p.PublicKey != wgPub {
		t.Error("keys did not survive parsing")
	}
	if len(p.Addresses) != 2 || p.Addresses[0] != "172.16.0.2/32" || p.Addresses[1] != "fd01::5/128" {
		t.Errorf("addresses = %v", p.Addresses)
	}
	if len(p.Reserved) != 3 || p.MTU != 1280 {
		t.Errorf("reserved = %v, mtu = %d", p.Reserved, p.MTU)
	}
	if n.Name != "WARP" {
		t.Errorf("name = %q", n.Name)
	}
}

// The same shortcut for a private peer would be a guess, and a tunnel built on
// a guessed key comes up and carries nothing.
func TestShortLinkToSomewhereElseStillFails(t *testing.T) {
	_, err := ParseNode("wireguard://" + wgPriv + "@203.0.113.7:51820")
	if err == nil {
		t.Fatal("accepted a link with no peer key for a peer we know nothing about")
	}
	if !strings.Contains(err.Error(), "peer public key") {
		t.Errorf("error %q does not name the missing field", err)
	}
}

// Short WARP links are what the generators produce: no peer key, no address,
// because for WARP both are the same for everyone. Every client that knows WARP
// fills them in, and refusing them is correct and useless.
func TestShortWARPLinkIsCompleted(t *testing.T) {
	n, err := ParseNode("wireguard://" + wgPriv + "@162.159.195.230:1843")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	p := n.WireGuard
	if p.PublicKey != warpPeerKey {
		t.Errorf("peer key = %q, want WARP's", p.PublicKey)
	}
	if len(p.Addresses) != 1 || p.Addresses[0] != warpInterfaceV4 {
		t.Errorf("addresses = %v, want %s", p.Addresses, warpInterfaceV4)
	}
	if p.Port != 1843 {
		t.Errorf("port = %d — the link's own port was replaced", p.Port)
	}
}

// The endpoint test decides whether anything is filled in at all.
func TestWARPEndpointRecognition(t *testing.T) {
	for _, h := range []string{"engage.cloudflareclient.com", "162.159.192.1", "162.159.195.230", "188.114.98.224", "2606:4700:d0::a29f:c001"} {
		if !looksLikeWARPEndpoint(h) {
			t.Errorf("%s is WARP and was not recognised", h)
		}
	}
	for _, h := range []string{"", "203.0.113.7", "example.com", "1.1.1.1", "cloudflare.com"} {
		if looksLikeWARPEndpoint(h) {
			t.Errorf("%s is not WARP and was taken for it", h)
		}
	}
}

// Keys are base64 and half the emitters do not escape them. "/" ends the
// authority for url.Parse, "+" becomes a space in a query string: both spellings
// are out there and both name the same key.
func TestWireGuardKeysSurviveTheirSpelling(t *testing.T) {
	// A key with both of the characters that break a naive parse.
	const awkward = "a/bcdefghijklmnopqrstuvwx+yzABCDEFGHIJKLMNQ="
	for _, tc := range []struct{ name, key string }{
		{"raw", awkward},
		{"percent-encoded", url.QueryEscape(awkward)},
		{"plus eaten by the query string", strings.ReplaceAll(awkward, "+", " ")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, err := ParseNode("wireguard://" + tc.key + "@1.2.3.4:51820?publickey=" + wgPub + "&address=10.0.0.2/32")
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if n.WireGuard.PrivateKey != awkward {
				t.Errorf("private key = %q, want %q", n.WireGuard.PrivateKey, awkward)
			}
			if n.WireGuard.Host != "1.2.3.4" || n.WireGuard.Port != 51820 {
				t.Errorf("endpoint = %s:%d — the key swallowed the host", n.WireGuard.Host, n.WireGuard.Port)
			}
		})
	}
}

// The failures that would otherwise show up as "connected, but nothing works".
func TestWireGuardRefusesWhatCannotConnect(t *testing.T) {
	for _, tc := range []struct{ name, raw, want string }{
		{"no interface address",
			"wireguard://" + wgPriv + "@1.2.3.4:51820?publickey=" + wgPub,
			"interface address"},
		{"no peer key",
			"wireguard://" + wgPriv + "@1.2.3.4:51820?address=10.0.0.2/32",
			"peer public key"},
		{"private key is not a key",
			"wireguard://hello@1.2.3.4:51820?publickey=" + wgPub + "&address=10.0.0.2/32",
			"private key"},
		{"peer key is the wrong length",
			"wireguard://" + wgPriv + "@1.2.3.4:51820?publickey=c2hvcnQ=&address=10.0.0.2/32",
			"peer public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseNode(tc.raw)
			if err == nil {
				t.Fatal("accepted a configuration that cannot carry traffic")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

// The keepalive comes in from a Clash entry, and stays when the form saves the
// link: it has no box of its own there.
func TestWireGuardKeepAliveIsKept(t *testing.T) {
	links, ok := ClashConfigsInText("proxies:\n  - {name: wg, type: wireguard, server: 192.0.2.1, port: 51820, ip: 10.0.0.2/32, private-key: \"" + wgPriv + "\", public-key: \"" + wgPub + "\", persistent-keepalive: 25}\n")
	if !ok || len(links) != 1 {
		t.Fatalf("links %v", links)
	}
	n := mustNode(t, links[0])
	if n.WireGuard.KeepAlive != 25 {
		t.Fatalf("keepalive %d in %s", n.WireGuard.KeepAlive, links[0])
	}
	f := ConfigToForm(n)
	f.Name = "renamed"
	raw, err := FormToURL(f)
	if err != nil {
		t.Fatal(err)
	}
	if got := mustNode(t, raw); got.WireGuard.KeepAlive != 25 || got.Name != "renamed" {
		t.Errorf("after the form: keepalive %d, name %q", got.WireGuard.KeepAlive, got.Name)
	}
}
