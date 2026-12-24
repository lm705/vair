package remote

import (
	"io"
	"net"
	"net/http"
	"testing"
	"testing/fstest"
	"time"

	"vair/internal/osutil"
)

const testKey = "0123456789abcdef0123456789abcdef"

var testUI = fstest.MapFS{
	"index.html":    {Data: []byte("<html><head></head><body></body></html>")},
	"assets/app.js": {Data: []byte("1")},
}

// A stop frees the port at once and does not wait for the pages that are open:
// their event streams end only when told to, and a request can be the one that
// asked for the stop.
func TestAStopDoesNotWaitForOpenPages(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(ln, testKey, testUI)
	go srv.serve()
	addr := ln.Addr().String()
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/wails/events", nil)
	req.AddCookie(&http.Cookie{Name: remoteCookie, Value: testKey})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the event stream answered %s", resp.Status)
	}
	ended := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, resp.Body); close(ended) }()

	began := time.Now()
	srv.close()
	if took := time.Since(began); took > time.Second {
		t.Errorf("the stop took %v", took)
	}
	again, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("the port is not free after the stop: %v", err)
	}
	again.Close()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Error("an open page's event stream outlived the server")
	}
	if srv.hub.add() != nil {
		t.Error("a page that asks after the stop gets a stream")
	}
}

// The reason on the settings screen names another program only when there is
// one.
func TestWhyThePortIsRefused(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, err = net.Listen("tcp4", ln.Addr().String())
	if !osutil.PortTaken(err) {
		t.Fatalf("a port in use reads as %v", err)
	}
	if got := whyNotListening(1, err); got != "port 1 is taken by another program" {
		t.Errorf("a port in use: %q", got)
	}
	if got := whyNotListening(1, io.EOF); got != "the server did not start; the log says why" {
		t.Errorf("another error: %q", got)
	}
}
