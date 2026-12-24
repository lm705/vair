package osutil

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A connection opened after the cached table was read still gets its program:
// it is the one being asked about, and it is always the newest.
func TestANewConnectionIsNamedDespiteTheCache(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	// Read the table now, before the connection exists.
	ProcessForLocalPort("127.0.0.1:1", time.Now())
	opened := time.Now()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := strings.ToLower(filepath.Base(os.Args[0]))
	if got := strings.ToLower(ProcessForLocalPort(c.LocalAddr().String(), opened)); got != want {
		t.Fatalf("program = %q, want %q", got, want)
	}
}
