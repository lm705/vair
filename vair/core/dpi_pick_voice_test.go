package core

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"vair/helper/api"
)

// The request is what the Discord app sends first: 74 bytes, type 1, length
// 70, the SSRC, empty address and port. The answer is type 2 for that SSRC.
func TestDiscordDiscoveryPacket(t *testing.T) {
	p := discordDiscoveryPacket(0x01020304)
	if len(p) != 74 {
		t.Fatalf("%d bytes, want 74", len(p))
	}
	if binary.BigEndian.Uint16(p[0:]) != 1 || binary.BigEndian.Uint16(p[2:]) != 70 || binary.BigEndian.Uint32(p[4:]) != 0x01020304 {
		t.Errorf("header % x", p[:8])
	}
	for i, b := range p[8:] {
		if b != 0 {
			t.Fatalf("byte %d of the address fields is %#x, want 0", 8+i, b)
		}
	}
	reply := append([]byte(nil), p...)
	binary.BigEndian.PutUint16(reply[0:], 2)
	if !isDiscoveryReply(reply, 0x01020304) {
		t.Error("a type-2 answer for the SSRC was not taken")
	}
	if isDiscoveryReply(reply, 0x01020305) {
		t.Error("an answer for another SSRC was taken")
	}
	if isDiscoveryReply(p, 0x01020304) {
		t.Error("the request itself was taken for the answer")
	}
	if isDiscoveryReply(reply[:40], 0x01020304) {
		t.Error("a short packet was taken")
	}
}

// voiceServer is a stand-in voice server on loopback: it answers IP discovery
// as Discord's do (answer true), answers with something else, or stays silent.
func voiceServer(t *testing.T, answer bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n != 74 || binary.BigEndian.Uint16(buf[0:]) != 1 {
				continue
			}
			out := append([]byte(nil), buf[:74]...)
			if answer {
				binary.BigEndian.PutUint16(out[0:], 2)
				copy(out[8:], "203.0.113.7")
			} else {
				out = []byte("something else")
			}
			pc.WriteTo(out, from) //nolint:errcheck
		}
	}()
	return pc.LocalAddr().String()
}

func shortVoiceWait(t *testing.T) {
	a, n := voiceAttempt, voiceAttempts
	voiceAttempt, voiceAttempts = 200*time.Millisecond, 2
	t.Cleanup(func() { voiceAttempt, voiceAttempts = a, n })
}

// One server that answers is enough; servers that stay silent or answer with
// something else are no answer; nothing at all is a timeout.
func TestProbeVoice(t *testing.T) {
	shortVoiceWait(t)
	ctx := context.Background()
	good := voiceServer(t, true)
	odd := voiceServer(t, false)
	silent := voiceServer(t, false)

	if p := probeVoice(ctx, []string{odd, good}); !p.OK {
		t.Errorf("with one server answering: %+v", p)
	}
	if p := probeVoice(ctx, []string{odd, silent}); p.OK || p.Err != "timeout" {
		t.Errorf("with no real answer: %+v, want a timeout", p)
	}
	if p := probeVoice(ctx, nil); p.OK {
		t.Errorf("with no servers: %+v", p)
	}

	// A cancelled check stops waiting at once.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	start := time.Now()
	if p := probeVoice(cctx, []string{odd}); p.OK {
		t.Errorf("a cancelled probe passed: %+v", p)
	}
	if d := time.Since(start); d > 150*time.Millisecond {
		t.Errorf("a cancelled probe took %v", d)
	}
}

// Discord's list gives the nearest regions first: a couple of servers of each,
// public addresses only, then the built-in ones, no address twice, a bounded
// number — all on the voice port.
func TestDiscordVoiceServers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[
			{"region":"finland","ips":["35.217.1.1","35.217.1.2","35.217.1.3"]},
			{"region":"odd","ips":["10.0.0.1","127.0.0.1","not an address","35.217.46.152"]},
			{"region":"helsinki","ips":["104.29.1.1"]}
		]`)) //nolint:errcheck
	}))
	defer srv.Close()
	saved := discordRTCURL
	discordRTCURL = srv.URL
	defer func() { discordRTCURL = saved }()

	got := discordVoiceServers(context.Background())
	var want []string
	for _, ip := range []string{"35.217.1.1", "35.217.1.2", "35.217.46.152", "104.29.1.1",
		"35.217.51.30", "35.217.38.111", "35.217.0.45", "35.217.19.49"} {
		want = append(want, net.JoinHostPort(ip, "50001"))
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("servers %v\nwant %v", got, want)
	}

	// No list: the built-in servers.
	discordRTCURL = srv.URL + "/missing\x00"
	got = discordVoiceServers(context.Background())
	if len(got) != len(discordVoiceFallback) || !strings.HasPrefix(got[0], discordVoiceFallback[0]+":") {
		t.Errorf("without the list: %v", got)
	}
}

// The voice is checked with Discord's set and the game filter on, right after
// Discord's addresses; not without the set, not with the filter off.
func TestVoicePickTarget(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() })
	game := func(on *bool) {
		settingsMu.Lock()
		appSettings.DPIGameFilter = on
		settingsMu.Unlock()
	}
	off, on := false, true

	game(nil) // never set: on
	if !voicePickWanted([]string{"youtube", "discord"}) {
		t.Error("the game filter as never set (on) and Discord chosen: no voice check")
	}
	if voicePickWanted([]string{"youtube"}) {
		t.Error("voice checked without Discord")
	}
	game(&off)
	if voicePickWanted([]string{"discord"}) {
		t.Error("voice checked with the game filter off")
	}
	game(&on)
	if !voicePickWanted([]string{"discord"}) {
		t.Error("the game filter on and Discord chosen: no voice check")
	}

	m := api.DPIManifest{Services: []api.DPIItem{
		{ID: "discord", Check: []string{"https://discord.com/"}},
		{ID: "youtube", Check: []string{"https://www.youtube.com/"}},
	}}
	got := dpiPickTargets(m, []string{"discord", "youtube"}, []string{"meduza.io"}, true)
	want := []DPIPickTarget{
		{Host: "discord.com", URL: "https://discord.com/"},
		{Host: voiceTargetHost, Kind: voiceTargetKind},
		{Host: "www.youtube.com", URL: "https://www.youtube.com/"},
		{Host: "meduza.io", URL: "https://meduza.io/"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("targets %v\nwant %v", got, want)
	}
	if got := dpiPickTargets(m, []string{"youtube"}, nil, true); len(got) != 1 || got[0].Kind != "" {
		t.Errorf("without Discord: %v", got)
	}
}

// The voice target goes to the voice probe, the others to the site probe, each
// in its place.
func TestProbeTargetsDispatch(t *testing.T) {
	savedSite, savedVoice := probeSite, probeVoice
	defer func() { probeSite, probeVoice = savedSite, savedVoice }()
	probeSite = func(_ context.Context, u string) DPIPickProbe { return DPIPickProbe{OK: true, Ms: len(u)} }
	var asked []string
	probeVoice = func(_ context.Context, servers []string) DPIPickProbe {
		asked = servers
		return DPIPickProbe{Err: "timeout"}
	}
	targets := []DPIPickTarget{
		{Host: "a.example", URL: "https://a.example/"},
		{Host: voiceTargetHost, Kind: voiceTargetKind},
	}
	got := probeTargets(context.Background(), targets, []string{"192.0.2.1:50001"})
	if !got[0].OK || got[0].Ms != len("https://a.example/") || got[1].OK || got[1].Err != "timeout" {
		t.Errorf("probes %+v", got)
	}
	if !reflect.DeepEqual(asked, []string{"192.0.2.1:50001"}) {
		t.Errorf("voice probe asked %v", asked)
	}
}

// An answer ends the probe: the silent servers are not waited for.
func TestProbeVoiceFirstAnswer(t *testing.T) {
	a, n := voiceAttempt, voiceAttempts
	voiceAttempt, voiceAttempts = 2*time.Second, 2
	t.Cleanup(func() { voiceAttempt, voiceAttempts = a, n })
	good := voiceServer(t, true)
	silent := voiceServer(t, false)
	start := time.Now()
	if p := probeVoice(context.Background(), []string{silent, good, silent}); !p.OK {
		t.Fatalf("with one server answering: %+v", p)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("the probe waited %v for the silent servers", d)
	}
}
