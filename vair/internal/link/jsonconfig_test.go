package link

import (
	"strings"
	"testing"
)

// What a JSON object can say and a link cannot, refused with the reason.
func TestOutboundsThatAreNotOneVPNServerAreRefused(t *testing.T) {
	cases := map[string]string{
		`{"protocol":"freedom","settings":{}}`:  "straight out",
		`{"type":"direct"}`:                     "straight out",
		`{"type":"selector","outbounds":["a"]}`: "chooses between",
		`{"type":"tor"}`:                        "not one Vair can run",
		`{"protocol":"vless","settings":{"vnext":[{"address":"a.net","port":1},{"address":"b.net","port":2}]}}`:                       "exactly one",
		`{"protocol":"vless","settings":{"vnext":[{"address":"a.net","port":443}]},"streamSettings":{"sockopt":{"dialerProxy":"x"}}}`: "Chain",
		`{"protocol":"trojan","settings":{"servers":[{"address":"a.net","port":443}]},"proxySettings":{"tag":"x"}}`:                   "Chain",
		`{"type":"vless","server":"a.net","server_port":443,"detour":"x"}`:                                                            "Chain",
		`{"type":"vless","server":"a.net"}`: "port",
		`{"name":"not an outbound"}`:        "neither",
	}
	for text, want := range cases {
		_, err := ParseNode(linkFor(t, text))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err %v, want it to say %q", text, err, want)
		}
	}
}

// The same outbound, written in another order or tagged differently, is the
// same link — and dedup sees one config.
func TestTheSameOutboundIsTheSameLink(t *testing.T) {
	a := linkFor(t, `{"tag":"one","protocol":"trojan","settings":{"servers":[{"address":"a.net","port":443,"password":"p"}]}}`)
	b := linkFor(t, `{"settings":{"servers":[{"password":"p","port":443,"address":"a.net"}]},"protocol":"trojan","tag":"two"}`)
	if NodeBody(a) != NodeBody(b) {
		t.Errorf("bodies differ:\n%s\n%s", NodeBody(a), NodeBody(b))
	}
	if DedupKey(a) != DedupKey(b) {
		t.Error("dedup keys differ for the same outbound")
	}
}
