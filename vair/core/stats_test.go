package core

import (
	"io"
	"strings"
	"sync/atomic"
	"testing"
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
	var down, server atomic.Int64
	established := "HTTP/1.1 200 Connection established\r\n\r\n"

	r := &countingReader{r: &chunks{parts: []string{established}}, n: &down, server: &server}
	io.Copy(io.Discard, r) //nolint:errcheck
	if server.Load() != 0 || down.Load() != int64(len(established)) {
		t.Fatalf("a handshake reply counted as the server's: server %d, down %d", server.Load(), down.Load())
	}

	hello := strings.Repeat("x", 2000) // a ServerHello with its certificate
	r = &countingReader{r: &chunks{parts: []string{established, hello}}, n: &down, server: &server}
	io.Copy(io.Discard, r) //nolint:errcheck
	if server.Load() != int64(len(hello)) {
		t.Fatalf("the server's answer was not counted: %d", server.Load())
	}
}
