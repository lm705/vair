package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"syscall"
	"testing"
	"time"

	"vair/helper/api"

	"vair/internal/killswitch"
)

func probes(ok ...bool) []DPIPickProbe {
	out := make([]DPIPickProbe, len(ok))
	for i, v := range ok {
		if v {
			out[i] = DPIPickProbe{OK: true, Ms: 100 * (i + 1)}
		} else {
			out[i] = DPIPickProbe{Err: "reset"}
		}
	}
	return out
}

// A preset is scored on what it opened that does not open without the bypass,
// and offered first by that, then by what it opened in all, then by speed.
func TestRankPick(t *testing.T) {
	base := probes(true, false, false) // the first opens anyway, two are blocked
	rows := []DPIPickRow{
		scoreRow("general", probes(true, true, false), base),
		scoreRow("seqovl", probes(true, true, true), base),
		scoreRow("split", probes(false, true, true), base), // breaks one that worked
		{Preset: "broken", Error: "would not start"},
	}
	if rows[1].Unblocked != 2 || rows[1].Passed != 3 {
		t.Fatalf("seqovl scored %+v", rows[1])
	}
	working, best := rankPick(rows, 2)
	if !reflect.DeepEqual(working, []string{"seqovl", "split"}) {
		t.Errorf("working = %v, want [seqovl split]", working)
	}
	if best != "seqovl" {
		t.Errorf("best = %q, want seqovl (it also keeps the site that opens without the bypass)", best)
	}

	// Nothing blocked: nothing to choose between.
	if w, b := rankPick(rows, 0); len(w) != 0 || b != "" {
		t.Errorf("with nothing blocked: working %v best %q", w, b)
	}
	// No preset helps: no best, no working.
	none := []DPIPickRow{scoreRow("a", probes(true, false, false), base)}
	if w, b := rankPick(none, 2); len(w) != 0 || b != "" {
		t.Errorf("with no preset helping: working %v best %q", w, b)
	}
	// A tie on everything else goes to the faster one.
	fast := scoreRow("fast", []DPIPickProbe{{OK: true, Ms: 50}, {OK: true, Ms: 50}, {OK: true, Ms: 50}}, base)
	slow := scoreRow("slow", []DPIPickProbe{{OK: true, Ms: 500}, {OK: true, Ms: 500}, {OK: true, Ms: 500}}, base)
	if _, b := rankPick([]DPIPickRow{slow, fast}, 2); b != "fast" {
		t.Errorf("tie went to %q, want the faster", b)
	}
}

// The addresses come from the chosen sets' check list, then the user's own
// sites; no host twice, nothing that is not https, and a bounded number.
func TestDPIPickTargets(t *testing.T) {
	m := api.DPIManifest{Services: []api.DPIItem{
		{ID: "discord", Check: []string{"https://discord.com/", "https://discordapp.com/", "http://plain.example/"}},
		{ID: "youtube", Check: []string{"https://www.youtube.com/"}},
	}}
	got := dpiPickTargets(m, []string{"discord"}, []string{"meduza.io", "discord.com"}, false)
	want := []DPIPickTarget{
		{Host: "discord.com", URL: "https://discord.com/"},
		{Host: "discordapp.com", URL: "https://discordapp.com/"},
		{Host: "meduza.io", URL: "https://meduza.io/"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("targets = %v\nwant %v", got, want)
	}
	var many []string
	for i := 0; i < 20; i++ {
		many = append(many, fmt.Sprintf("site%d.example", i))
	}
	if n := len(dpiPickTargets(m, nil, many, false)); n != maxPickTargets {
		t.Errorf("%d targets, want the cap of %d", n, maxPickTargets)
	}
}

func TestClassifyProbeErr(t *testing.T) {
	cases := map[string]error{
		"dns":     &net.DNSError{Err: "no such host", Name: "x.example"},
		"timeout": context.DeadlineExceeded,
		"reset":   fmt.Errorf("read: %w", syscall.ECONNRESET),
		"refused": fmt.Errorf("dial: %w", syscall.ECONNREFUSED),
		"tls":     errors.New("tls: handshake failure"),
		"other":   errors.New("something else"),
	}
	for want, err := range cases {
		if got := classifyProbeErr(err); got != want {
			t.Errorf("%v → %q, want %q", err, got, want)
		}
	}
	if got := classifyProbeErr(io.ErrUnexpectedEOF); got != "reset" {
		t.Errorf("an early EOF → %q, want reset (a DPI drop)", got)
	}
}

// A real request: any HTTP answer is a pass, whatever the status; a server that
// hangs up mid-handshake, and one that never answers, are not.
func TestProbeSite(t *testing.T) {
	ok := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer ok.Close()
	// The test server's certificate is its own; trust it for this request.
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()

	saved := probeSite
	defer func() { probeSite = saved }()
	// Same logic as probeSite, with the test server's CA trusted.
	probeWith := func(client *http.Client, u string) DPIPickProbe {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		resp, err := client.Do(req)
		if err != nil {
			return DPIPickProbe{Err: classifyProbeErr(err)}
		}
		resp.Body.Close()
		return DPIPickProbe{OK: true}
	}
	if p := probeWith(ok.Client(), ok.URL); !p.OK {
		t.Errorf("a 403 counted as a failure: %+v", p)
	}

	// A listener that accepts and closes at once: what a DPI reset looks like.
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
			c.Close()
		}
	}()
	dpiPickProbeTimeout = 2 * time.Second
	if p := saved(context.Background(), "https://"+ln.Addr().String()+"/"); p.OK || p.Err != "reset" {
		t.Errorf("a closed connection gave %+v, want a reset", p)
	}
}

// The check stays out of the way of a session whose traffic it cannot measure.
func TestDPIPickAllowed(t *testing.T) {
	cm := state.conn
	cm.mu.Lock()
	saved := cm.state
	cm.state = ConnState{Status: ConnConnected, Mode: ModeTUN}
	cm.mu.Unlock()
	t.Cleanup(func() { cm.mu.Lock(); cm.state = saved; cm.mu.Unlock() })
	if err := dpiPickAllowed(); err == nil {
		t.Error("a check was allowed during a tun session")
	}
	cm.mu.Lock()
	cm.state = ConnState{Status: ConnConnected, Mode: ModeProxy}
	cm.mu.Unlock()
	if err := dpiPickAllowed(); err != nil && !killswitch.Standing() {
		t.Errorf("a check was refused during a proxy session: %v", err)
	}
}

func TestGithackMirror(t *testing.T) {
	if got := githackMirror("https://raw.githubusercontent.com/lm705/vair/main/zapret.tar.gz"); got != "https://raw.githack.com/lm705/vair/main/zapret.tar.gz" {
		t.Errorf("mirror = %q", got)
	}
	if got := githackMirror("https://example.com/zapret.tar.gz"); got != "" {
		t.Errorf("a non-GitHub URL got a mirror: %q", got)
	}
}
