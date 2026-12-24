package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A subscription link's path and query are its token: neither the printed
// line nor the error shown in the list of sources may carry them.
func TestAFailedSourceDoesNotPrintItsToken(t *testing.T) {
	const token = "c2VjcmV0LXRva2Vu"
	link := "http://127.0.0.1:1/sub/" + token + "?flag=" + token
	_, err := (&http.Client{Timeout: 2 * time.Second}).Get(link)
	if err == nil {
		t.Skip("something answered on port 1")
	}
	if !strings.Contains(err.Error(), token) {
		t.Fatalf("the client no longer puts the URL in its error (%v): this test checks nothing", err)
	}
	if got := fetchErrText(err); strings.Contains(got, token) || got == "" {
		t.Errorf("error text = %q, want what went wrong without the link", got)
	}
	for in, want := range map[string]string{
		link:                              "http://127.0.0.1:1/…",
		"https://panel.example.com":       "https://panel.example.com",
		"https://panel.example.com/":      "https://panel.example.com",
		"https://u:p@panel.example.com/x": "https://panel.example.com/…",
		"not a link":                      "(source)",
	} {
		if got := sourceForLog(in); got != want {
			t.Errorf("sourceForLog(%q) = %q, want %q", in, got, want)
		}
	}
}

// A redirect is not followed out of encryption, and the server it leads to is
// not told the address it came from: the address of a subscription is its key.
func TestARedirectGivesNothingAway(t *testing.T) {
	var referer atomic.Value
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		referer.Store(r.Header.Get("Referer"))
		io.WriteString(w, "ok")
	}))
	defer plain.Close()
	front := func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, http.StatusFound) }

	tls := httptest.NewTLSServer(http.HandlerFunc(front))
	defer tls.Close()
	c := ownHTTPClient(5 * time.Second)
	c.Transport = tls.Client().Transport
	if _, err := c.Get(tls.URL + "/sub/secret"); err == nil || fetchErrText(err) != errPlainRedirect.Error() {
		t.Errorf("from https to http: %v", err)
	}
	if referer.Load() != nil {
		t.Error("the address without encryption was asked")
	}

	open := httptest.NewServer(http.HandlerFunc(front))
	defer open.Close()
	resp, err := ownHTTPClient(5 * time.Second).Get(open.URL + "/sub/secret")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := referer.Load(); got != "" {
		t.Errorf("the next server was told %q", got)
	}
}
