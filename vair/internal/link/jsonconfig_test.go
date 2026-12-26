package link

import (
	"encoding/json"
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

// Configurations written for earlier versions of xray run on the one Vair
// ships, which refuses their "vnext" and "servers" and ignores their "mux".
func TestAnXrayOutboundIsWrittenTheNewWay(t *testing.T) {
	for in, want := range map[string]string{
		`{"protocol":"vless","settings":{"vnext":[{"address":"a.net","port":443,"users":[{"id":"u","encryption":"none","flow":"xtls-rprx-vision","level":0}]}]},"mux":{"enabled":false,"concurrency":-1}}`: `{"protocol":"vless","settings":{"address":"a.net","encryption":"none","flow":"xtls-rprx-vision","id":"u","level":0,"port":443},"tag":"proxy"}`,
		`{"protocol":"vmess","settings":{"vnext":[{"address":"a.net","port":443,"users":[{"id":"u","security":"auto"}]}]},"mux":{"enabled":true}}`:                                                         `{"protocol":"vmess","settings":{"address":"a.net","id":"u","multiplex":{"maxInnerConns":8},"port":443,"security":"auto"},"tag":"proxy"}`,
		`{"protocol":"vless","settings":{"address":"a.net","port":443,"id":"u"},"mux":{"enabled":true,"concurrency":-1,"xudpConcurrency":16,"xudpProxyUDP443":"allow"}}`:                                   `{"protocol":"vless","settings":{"address":"a.net","id":"u","multiplex":{"xudpMaxInnerConns":16,"xudpProxyUDP443":"allow"},"port":443},"tag":"proxy"}`,
		`{"protocol":"trojan","settings":{"servers":[{"address":"a.net","port":443,"password":"p"}]},"mux":{"enabled":true,"concurrency":8}}`:                                                              `{"protocol":"trojan","settings":{"address":"a.net","password":"p","port":443},"tag":"proxy"}`,
		`{"protocol":"socks","settings":{"servers":[{"address":"a.net","port":1080,"users":[{"user":"n","pass":"p"}]}]}}`:                                                                                  `{"protocol":"socks","settings":{"address":"a.net","pass":"p","port":1080,"user":"n"},"tag":"proxy"}`,
	} {
		n, err := ParseNode(linkFor(t, in))
		if err != nil {
			t.Fatal(err)
		}
		before, _ := json.Marshal(n.JSON.Outbound)
		if got, _ := json.Marshal(JSONOutboundFor(n.JSON, "xray")); string(got) != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
		if after, _ := json.Marshal(n.JSON.Outbound); string(after) != string(before) {
			t.Errorf("the configuration itself was changed: %s", after)
		}
	}
}

func TestTheTransportByItsNewerName(t *testing.T) {
	for stream, want := range map[string]string{
		`{"method":"xhttp"}`:                  "xhttp",
		`{"method":"ws","network":"raw"}`:     "ws",
		`{"network":"grpc"}`:                  "grpc",
		`{"network":"raw","security":"none"}`: "tcp",
	} {
		n, err := ParseNode(linkFor(t, `{"protocol":"vless","settings":{"address":"192.0.2.1","port":443,
			"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"},"streamSettings":`+stream+`}`))
		if err != nil || n.Network != want {
			t.Errorf("%s: %v %v", stream, n, err)
		}
	}
}
