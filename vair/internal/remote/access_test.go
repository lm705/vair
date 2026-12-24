package remote

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/application"
)

const pageHost = "192.0.2.5:19876"

func testServer(t *testing.T) *server {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return newServer(ln, testKey, testUI)
}

func ask(h http.Handler, method, target, cookie, body string, header ...string) *http.Response {
	r := httptest.NewRequest(method, "http://"+pageHost+target, strings.NewReader(body))
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: remoteCookie, Value: cookie})
	}
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result()
}

// The key opens the page and leaves the address; the cookie does the rest; and
// without either nothing is answered.
func TestTheKeyOpensThePageAndLeavesTheAddress(t *testing.T) {
	s := testServer(t)
	resp := ask(s, "GET", "/?key="+testKey, "", "")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("the link answered %s to %q", resp.Status, resp.Header.Get("Location"))
	}
	if c := resp.Cookies(); len(c) != 1 || c[0].Value != testKey || !c[0].HttpOnly || c[0].MaxAge <= 0 {
		t.Fatalf("the link set %v", c)
	}
	resp = ask(s, "GET", "/", testKey, "")
	page, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), remoteMarker) {
		t.Errorf("the page: %s, %q", resp.Status, page)
	}
	if len(resp.Cookies()) != 1 {
		t.Error("opening the page does not renew the cookie")
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, scriptHash(remoteMarkerJS)) {
		t.Errorf("the marker's script is not allowed by %q", csp)
	}
	// An old link in a page that has the new key.
	if resp = ask(s, "GET", "/?key=old", testKey, ""); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("an old link with a valid cookie: %s", resp.Status)
	}
	for _, c := range []struct{ target, cookie string }{
		{"/", ""}, {"/", "wrong"}, {"/?key=wrong", ""}, {"/?key=", ""}, {"/assets/app.js", ""},
		{"/wails/events", ""}, {"/wails/runtime", ""}, {"/assets/app.js?key=" + testKey, ""},
	} {
		if resp = ask(s, "GET", c.target, c.cookie, ""); resp.StatusCode != http.StatusForbidden || len(resp.Cookies()) != 0 {
			t.Errorf("%s with cookie %q: %s", c.target, c.cookie, resp.Status)
		}
	}
	s.ended.Store(true)
	if resp = ask(s, "GET", "/", testKey, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a stopped server answered %s", resp.Status)
	}
}

func callBody(object int, args string) string {
	return fmt.Sprintf(`{"object":%d,"method":0,"args":%s}`, object, args)
}

// A page may call the methods listed for it and nothing else of what the
// native window can ask Wails for.
func TestAPageCallsOnlyWhatIsListed(t *testing.T) {
	old := webMethods
	defer func() { webMethods = old }()
	SetMethods([]string{"a.Service.Yes"})
	var ended atomicFalse
	c := newCalls(&ended)
	var ran []string
	c.run = func(ctx context.Context, r *application.RuntimeRequest) (any, error) {
		if !FromWeb(ctx) {
			t.Error("the method is not told that a page calls")
		}
		ran = append(ran, r.Args.String())
		return "done", nil
	}
	yes, no := methodID("a.Service.Yes"), methodID("a.Service.No")
	post := func(body string, header ...string) int {
		return ask(c, "POST", "/wails/runtime", "", body, append([]string{"Origin", "http://" + pageHost}, header...)...).StatusCode
	}
	good := callBody(objCall, fmt.Sprintf(`{"call-id":"1","methodID":%d,"args":[]}`, yes))
	if got := post(good); got != http.StatusOK || len(ran) != 1 {
		t.Fatalf("a listed method: %d, ran %q", got, ran)
	}
	for what, body := range map[string]string{
		"a method that is not listed":  callBody(objCall, fmt.Sprintf(`{"call-id":"1","methodID":%d,"args":[]}`, no)),
		"a method by name":             callBody(objCall, `{"call-id":"1","methodName":"a.Service.No"}`),
		"a listed id beside a name":    callBody(objCall, fmt.Sprintf(`{"call-id":"1","methodID":%d,"MethodName":"a.Service.No"}`, yes)),
		"the clipboard":                callBody(1, `{}`),
		"the end of the program":       callBody(2, `{}`),
		"a file dialog":                callBody(5, `{}`),
		"a window":                     callBody(6, `{}`),
		"the computer's browser":       callBody(9, `{"url":"https://example.com"}`),
		"no object":                    `{"method":0}`,
		"nothing (the query fallback)": ``,
	} {
		if got := post(body); got == http.StatusOK {
			t.Errorf("%s went through", what)
		}
	}
	if resp := ask(c, "POST", "/wails/runtime?object=1&method=1", "", "", "Origin", "http://"+pageHost); resp.StatusCode == http.StatusOK {
		t.Error("a call in the address went through")
	}
	// Another page, even one this computer serves on another port.
	for _, origin := range []string{"", "null", "http://192.0.2.5:8080", "http://example.com"} {
		if resp := ask(c, "POST", "/wails/runtime", "", good, "Origin", origin); resp.StatusCode != http.StatusForbidden {
			t.Errorf("a call from the page of %q: %s", origin, resp.Status)
		}
	}
	if len(ran) != 1 {
		t.Errorf("ran %q", ran)
	}
	// A key taken back while the request was on its way.
	ended = true
	if got := post(good); got != http.StatusForbidden || len(ran) != 1 {
		t.Errorf("a call after the stop: %d", got)
	}
}

type atomicFalse bool

func (b *atomicFalse) Load() bool { return bool(*b) }

// A large call comes in pieces and is judged as a whole.
func TestALargeCallComesInPieces(t *testing.T) {
	old := webMethods
	defer func() { webMethods = old }()
	SetMethods([]string{"a.Service.Yes"})
	var ended atomicFalse
	c := newCalls(&ended)
	var got string
	c.run = func(_ context.Context, r *application.RuntimeRequest) (any, error) {
		got = r.Args.String()
		return map[string]int{"n": 1}, nil
	}
	send := func(body string, id string, index, total int) *http.Response {
		return ask(c, "POST", "/wails/runtime", "", body, "Origin", "http://"+pageHost, "x-wails-chunk-id", id,
			"x-wails-chunk-index", fmt.Sprint(index), "x-wails-chunk-total", fmt.Sprint(total))
	}
	args := fmt.Sprintf(`{"call-id":"1","methodID":%d,"args":["%s"]}`, methodID("a.Service.Yes"), strings.Repeat("ж", 1000))
	whole := callBody(objCall, args)
	for i, part := range []string{whole[1500:], whole[:700], whole[700:1500]} { // out of order
		index := []int{2, 0, 1}[i]
		resp := send(part, "a", index, 3)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("piece %d: %s", index, resp.Status)
		}
		if b, _ := io.ReadAll(resp.Body); (i == 2) != (string(b) == `{"n":1}`) {
			t.Errorf("piece %d answered %q", index, b)
		}
	}
	if got != args {
		t.Error("the call did not come out whole")
	}
	got = ""
	send(callBody(1, `{}`)[:5], "b", 0, 2)
	if resp := send(callBody(1, `{}`)[5:], "b", 1, 2); resp.StatusCode != http.StatusForbidden || got != "" {
		t.Errorf("the clipboard asked for in pieces: %s", resp.Status)
	}
	for _, bad := range [][2]int{{0, 0}, {0, maxChunks + 1}, {-1, 2}, {2, 2}} {
		if resp := send("x", "c", bad[0], bad[1]); resp.StatusCode == http.StatusOK {
			t.Errorf("piece %v was taken", bad)
		}
	}
	for i := range maxUploads + 1 {
		resp := send("x", fmt.Sprint("d", i), 0, 2)
		if (resp.StatusCode == http.StatusOK) != (i < maxUploads) {
			t.Errorf("unfinished call %d: %s", i, resp.Status)
		}
	}
	if !json.Valid([]byte(whole)) {
		t.Fatal("the test's own call is not JSON")
	}
}

// The web interface is for the networks the computer is on.
func TestOnlyDevicesAroundAreAnswered(t *testing.T) {
	own := []ownNet{
		{"Ethernet", netip.MustParsePrefix("192.168.1.10/24")},
		{"Radmin VPN", netip.MustParsePrefix("26.1.2.3/8")},
		{"Tailscale", netip.MustParsePrefix("100.101.102.103/32")},
		{"ppp0", netip.MustParsePrefix("203.0.113.7/32")},
		{"eth1", netip.MustParsePrefix("198.51.100.4/24")},
	}
	for ip, want := range map[string]bool{
		"127.0.0.1":     true,
		"192.168.1.20":  true,
		"26.200.1.1":    true,
		"100.90.0.1":    true, // another device of the same tailnet
		"203.0.113.7":   true, // this computer, by its public address
		"192.168.2.20":  false,
		"10.0.0.4":      false,
		"203.0.113.8":   false,
		"198.51.100.77": false, // a public network: strangers
		"8.8.8.8":       false,
	} {
		if got := isNear(netip.MustParseAddr(ip), own); got != want {
			t.Errorf("%s: near = %v", ip, got)
		}
	}
	if isNear(netip.MustParseAddr("100.90.0.1"), own[3:]) {
		t.Error("a neighbour behind the provider's NAT passes for a tailnet device")
	}
}
