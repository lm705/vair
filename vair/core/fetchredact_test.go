package core

import (
	"net/http"
	"strings"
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
