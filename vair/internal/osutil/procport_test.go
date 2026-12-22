package osutil

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The lookup has to find THIS process for a port this process is holding —
// which is the only case that can be checked without guessing at what else is
// running on the machine.
func TestProcessForLocalPortFindsThisProgram(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener")
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Skip("cannot dial the listener")
	}
	defer c.Close()
	srv, err := ln.Accept()
	if err != nil {
		t.Skip("no accept")
	}
	defer srv.Close()

	want := strings.ToLower(filepath.Base(os.Args[0]))
	got := strings.ToLower(ProcessForLocalPort(c.LocalAddr().String(), time.Now()))
	if got == "" {
		t.Skipf("no owner reported for %s — the table is not readable here", c.LocalAddr())
	}
	if !strings.HasPrefix(want, strings.TrimSuffix(got, ".exe")) &&
		!strings.HasPrefix(got, strings.TrimSuffix(want, ".exe")) {
		t.Errorf("port owner = %q, want this test binary (%q)", got, want)
	}
}

// A browser opens a page's connections in a burst, and each one is looked up
// the moment its request arrives. With "read the table again at most every
// 100 ms" every connection after the first came back without a program — 19 of
// 20 here, and a dash in the program column for most of what Chrome opened.
func TestABurstOfConnectionsIsNamed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener")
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
	want := strings.ToLower(filepath.Base(os.Args[0]))
	if got := ProcessForLocalPort("127.0.0.1:1", time.Now()); got != "" {
		t.Skip("port 1 has an owner here")
	}
	missed := 0
	for i := 0; i < 20; i++ {
		opened := time.Now()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		got := strings.ToLower(ProcessForLocalPort(c.LocalAddr().String(), opened))
		if !strings.HasPrefix(want, strings.TrimSuffix(got, ".exe")) || got == "" {
			missed++
		}
	}
	if missed > 0 {
		t.Errorf("%d of 20 connections opened in a burst came back without this program", missed)
	}
}
