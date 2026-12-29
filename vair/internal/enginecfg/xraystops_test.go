package enginecfg

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"vair/internal/link"
)

func TestAServerThatStopsXrayIsNotGivenToIt(t *testing.T) {
	long := strings.Repeat("a", 8200)
	raw := func(outbound string) string {
		return "vair-json://" + base64.RawURLEncoding.EncodeToString([]byte(outbound)) + "#a"
	}
	const server = `"protocol":"vless","settings":{"address":"192.0.2.1","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}`
	disguise := func(request string) string {
		return raw(`{` + server + `,"streamSettings":{"network":"raw","rawSettings":{"header":{"type":"http","request":` + request + `}}}}`)
	}
	mask := func(settings string) string {
		return `{"tcp":[{"type":"fragment","settings":` + settings + `}]}`
	}
	const vless = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:443?security=tls&type=tcp&headerType=http"
	const xhttp = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:443?security=tls&type=xhttp&extra="
	for text, why := range map[string]string{
		xhttp + url.QueryEscape(`{"downloadSettings":{"port":443,"network":"xhttp"}}`) + "#a":                                                         downloadNowhere,
		xhttp + url.QueryEscape(`{"downloadSettings":{"address":"192.0.2.2","port":443,"network":"xhttp"}}`) + "#a":                                   "",
		xhttp + url.QueryEscape(`{"downloadSettings":{"address":"192.0.2.2","port":443,"method":"splithttp"}}`) + "#a":                                "",
		xhttp + url.QueryEscape(`{"downloadSettings":{"address":"192.0.2.2","port":443}}`) + "#a":                                                     downloadOther,
		xhttp + url.QueryEscape(`{"downloadSettings":{"address":"192.0.2.2","port":443,"network":"xhttp","sockopt":{"dialerProxy":"proxy"}}}`) + "#a": throughAnother,
		xhttp + url.QueryEscape(`{"downloadSettings":{"address":"192.0.2.2","port":443,"network":"xhttp","sockopt":{"dialerProxy":""}}}`) + "#a":      "",
		raw(`{` + server + `,"streamSettings":{"network":"raw","SockOpt":{"DialerProxy":"proxy"}}}`):                                                  throughAnother,
		raw(`{` + server + `,"ProxySettings":{"Tag":"proxy"}}`):                                                                                       throughAnother,
		vless + "&fm=" + url.QueryEscape(mask(`{"packets":"1-3","length":"-1","delay":"1"}`)) + "#a":                                                  maskNegative,
		vless + "&fm=" + url.QueryEscape(mask(`{"packets":"1-3","lengths":["1-3","-5-5"]}`)) + "#a":                                                   maskNegative,
		vless + "&fm=" + url.QueryEscape(mask(`{"packets":"1-3","lengths":[-1]}`)) + "#a":                                                             maskNegative,
		vless + "&fm=" + url.QueryEscape(mask(`{"packets":"tlshello","length":"100-200","delay":"10-20"}`)) + "#a":                                    "",
		vless + "&fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"-1"}}]}`) + "#a":                                       "",
		vless + "&host=" + long + "#a":                     disguiseTooLong,
		vless + "&path=/" + long + "#a":                    disguiseTooLong,
		vless + "&host=example.com&path=/a#a":              "",
		disguise(`{"path":["/` + long + `"]}`):             disguiseTooLong,
		disguise(`{"headers":{"Host":["` + long + `"]}}`):  disguiseTooLong,
		disguise(`{"headers":{"Host":["example.com"]}}`):   "",
		raw(`{` + server + `,"sendThrough":"a/b"}`):        sendThroughName,
		raw(`{` + server + `,"SendThrough":"origin"}`):     sendThroughName,
		raw(`{` + server + `,"sendThrough":""}`):           sendThroughName,
		raw(`{` + server + `,"sendThrough":"192.0.2.7"}`):  "",
		raw(`{` + server + `,"sendThrough":"fd00::/120"}`): "",
	} {
		n, err := link.ParseNode(text)
		if err != nil {
			t.Fatal(err)
		}
		if got := UnsupportedReason(n); got != why {
			t.Errorf("%q, want %q: %.200s", got, why, text)
		}
	}
}

func TestAHopThatStopsXrayIsNotGivenToIt(t *testing.T) {
	const good = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:443?security=tls&type=xhttp"
	var hops []*link.Node
	for _, text := range []string{good + "#a", good + "&extra=" + url.QueryEscape(`{"downloadSettings":{"port":443,"network":"xhttp"}}`) + "#b"} {
		n, err := link.ParseNode(text)
		if err != nil {
			t.Fatal(err)
		}
		hops = append(hops, n)
	}
	if _, why := SplitChain(hops); why != downloadNowhere {
		t.Errorf("%q", why)
	}
	if _, why := SplitChain([]*link.Node{hops[0], hops[0]}); why != "" {
		t.Errorf("%q", why)
	}
}
