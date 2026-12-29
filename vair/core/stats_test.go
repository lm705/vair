package core

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// chunks hands its parts out one Read at a time, the way a socket does.
type chunks struct{ parts []string }

func (c *chunks) Read(p []byte) (int, error) {
	if len(c.parts) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.parts[0])
	c.parts = c.parts[1:]
	return n, nil
}

// The engine's own reply to the proxy handshake is not the server answering:
// a connection that gets only that back adds nothing to ServerDown, and one the
// server answers does.
func TestOnlyTheServersBytesProveItIsAlive(t *testing.T) {
	l := newLeg("test")
	relayed := newLegSwitch(l).begin(nopConn{})
	down, server, back := &l.counter.Down, &l.counter.ServerDown, &relayed.back
	established := "HTTP/1.1 200 Connection established\r\n\r\n"

	r := &countingReader{r: &chunks{parts: []string{established}}, of: relayed, back: true}
	io.Copy(io.Discard, r) //nolint:errcheck
	if server.Load() != 0 || down.Load() != int64(len(established)) {
		t.Fatalf("a handshake reply counted as the server's: server %d, down %d", server.Load(), down.Load())
	}

	hello := strings.Repeat("x", 2000) // a ServerHello with its certificate
	r = &countingReader{r: &chunks{parts: []string{established, hello}}, of: relayed, back: true}
	io.Copy(io.Discard, r) //nolint:errcheck
	if server.Load() != int64(len(hello)) || back.Load() != server.Load() {
		t.Fatalf("the server's answer was not counted: %d, for its connection %d", server.Load(), back.Load())
	}
}

// flakyListener fails once before it goes on accepting.
type flakyListener struct {
	net.Listener
	failed atomic.Bool
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failed.CompareAndSwap(false, true) {
		return nil, errors.New("accept: connection reset")
	}
	return l.Listener.Accept()
}

// One failed accept used to end the loop: the port went on taking connections
// and nobody answered them.
func TestTheProxyPortOutlivesAFailedAccept(t *testing.T) {
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer engine.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		serveCounted(ctx, &flakyListener{Listener: ln}, legTo(engine.Listener.Addr().(*net.TCPAddr).Port), "proxy-http")
		close(ended)
	}()
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	if resp, err := client.Get("http://" + ln.Addr().String()); err != nil {
		t.Error(err)
	} else {
		resp.Body.Close()
	}
	cancel()
	ln.Close()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Error("the loop goes on after its listener is closed")
	}
}
