package dpi

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Discord's voice, in the preset picker. A site check opens a page over TLS;
// Discord's voice is not that. The app is handed a voice server's address and
// speaks UDP to it, and the first thing it sends is an IP discovery request —
// 74 bytes, the packet the presets' game section ("#@game", the game filter)
// is for: zapret2 knows it as the discord_ip_discovery payload, and a DPI that
// blocks Discord's voice blocks it there. The server answers with the address
// it saw. So the check sends that request to a few of Discord's voice servers,
// straight out like the bypass's own traffic, and counts an answer from any of
// them as the voice getting through.
//
// It says whether the voice can start, not how it sounds: the stream after the
// first packets is not measured.

// voiceTargetKind marks the picker's target for Discord's voice.
const voiceTargetKind = "voice"

// voiceTargetHost names it in the result; not a host name, so no site the user
// adds can take its place.
const voiceTargetHost = "Discord voice"

// discordVoiceService is the bundle's set that carries Discord: the voice is
// checked when it is among the sets checked.
const discordVoiceService = "discord"

// discordVoicePort is where the voice servers take IP discovery. They answer
// on 50001-50008 (50000 is closed); the presets' game section takes UDP to
// 50000-50100.
var discordVoicePort = 50001

// discordRTCURL lists Discord's voice servers by region, nearest first — what
// the app asks to pick one.
var discordRTCURL = "https://latency.discord.media/rtc"

// discordVoiceFallback are voice servers to try when the list cannot be had
// (discord.media may be blocked itself): Discord's Finland region on Google
// Cloud, which answered IP discovery when this was written. One that has gone
// stale just does not answer, and the others still count.
var discordVoiceFallback = []string{"35.217.46.152", "35.217.51.30", "35.217.38.111", "35.217.0.45", "35.217.19.49"}

// maxVoiceServers bounds the servers one probe asks; they are asked at once.
const maxVoiceServers = 12

// voiceAttempt is how long one request waits for its answer before it is sent
// again; voiceAttempts is how many times it is sent.
var (
	voiceAttempt  = 1500 * time.Millisecond
	voiceAttempts = 2
)

// voicePickWanted reports whether a check of these sets includes the voice:
// Discord is among them and the game filter, which runs the presets' voice
// section, is on. With the filter off no preset touches the voice, and it
// would count against every one of them.
func voicePickWanted(sets []string) bool {
	if !Load().GameFilter {
		return false
	}
	for _, id := range sets {
		if id == discordVoiceService {
			return true
		}
	}
	return false
}

// discordVoiceServers is where the voice probe goes: the nearest servers of
// Discord's list, a couple per region, then the fallback ones — as ip:port. The
// list is asked for straight out, as the probe goes.
func discordVoiceServers(ctx context.Context) []string {
	var ips []string
	seen := map[string]bool{}
	add := func(ip string) bool {
		a := net.ParseIP(ip)
		if a == nil || len(ips) >= maxVoiceServers || seen[a.String()] {
			return false
		}
		// The list is someone else's answer: only public addresses are probed.
		if !a.IsGlobalUnicast() || a.IsPrivate() {
			return false
		}
		seen[a.String()] = true
		ips = append(ips, a.String())
		return true
	}
	for _, r := range fetchDiscordRTC(ctx) {
		taken := 0
		for _, ip := range r.IPs {
			if taken >= 2 || len(ips) >= maxVoiceServers-len(discordVoiceFallback) {
				break
			}
			if add(ip) {
				taken++
			}
		}
	}
	for _, ip := range discordVoiceFallback {
		add(ip)
	}
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = net.JoinHostPort(ip, strconv.Itoa(discordVoicePort))
	}
	return out
}

type discordRTCRegion struct {
	Region string   `json:"region"`
	IPs    []string `json:"ips"`
}

// fetchDiscordRTC asks for Discord's voice server list; nil when it cannot be
// had in a few seconds.
func fetchDiscordRTC(ctx context.Context) []discordRTCRegion {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: dialSite}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discordRTCURL, nil)
	if err != nil {
		return nil
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		Logf("info", "DPI preset check: Discord's voice server list did not come (%v); trying the built-in servers", err)
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var list []discordRTCRegion
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&list); err != nil {
		return nil
	}
	return list
}

// discordDiscoveryPacket is the IP discovery request: type 1, length 70, the
// SSRC, then the address and port fields, empty.
func discordDiscoveryPacket(ssrc uint32) []byte {
	b := make([]byte, 74)
	binary.BigEndian.PutUint16(b[0:], 1)
	binary.BigEndian.PutUint16(b[2:], 70)
	binary.BigEndian.PutUint32(b[4:], ssrc)
	return b
}

// isDiscoveryReply reports whether b is the answer to the request for ssrc:
// type 2, length 70, the same SSRC.
func isDiscoveryReply(b []byte, ssrc uint32) bool {
	return len(b) >= 74 && binary.BigEndian.Uint16(b[0:]) == 2 &&
		binary.BigEndian.Uint16(b[2:]) == 70 && binary.BigEndian.Uint32(b[4:]) == ssrc
}

// probeVoice asks every server at once and passes on the first answer, which
// is also the fastest; the rest are not waited for. Each server gets a socket
// of its own and a new one on every pass — a new flow, which is what the
// bypass acts on.
var probeVoice = func(ctx context.Context, servers []string) PickProbe {
	if len(servers) == 0 {
		return PickProbe{Err: "other"}
	}
	ctx, cancel := context.WithCancel(ctx)
	type res struct {
		ms  int
		err error
	}
	results := make(chan res, len(servers))
	var wg sync.WaitGroup
	// The servers still waiting are let go when an answer is in.
	defer func() { cancel(); wg.Wait() }()
	for _, s := range servers {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			ms, err := askVoiceServer(ctx, addr)
			results <- res{ms: ms, err: err}
		}(s)
	}
	var firstErr error
	timedOut := false
	for range servers {
		r := <-results
		switch {
		case r.err == nil:
			return PickProbe{OK: true, Ms: r.ms}
		case isVoiceTimeout(r.err):
			timedOut = true
		case firstErr == nil:
			firstErr = r.err
		}
	}
	if timedOut || firstErr == nil {
		return PickProbe{Err: "timeout"}
	}
	e := classifyProbeErr(firstErr)
	if e == "reset" {
		// UDP has no connection to cut: a "reset" here is the port refusing.
		e = "refused"
	}
	return PickProbe{Err: e}
}

var errVoiceNoAnswer = errors.New("no answer")

func isVoiceTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, errVoiceNoAnswer) || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// askVoiceServer sends the request to one server, again if no answer comes,
// and returns how long the answer took from the first send.
func askVoiceServer(ctx context.Context, addr string) (int, error) {
	var ssrcB [4]byte
	if _, err := rand.Read(ssrcB[:]); err != nil {
		return 0, err
	}
	ssrc := binary.BigEndian.Uint32(ssrcB[:]) | 1
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	// Cancelled — the check, or another server answered first: the socket is
	// closed under the read, which a read deadline set in the loop cannot undo.
	stop := context.AfterFunc(ctx, func() { conn.Close() }) //nolint:errcheck
	defer stop()
	pkt := discordDiscoveryPacket(ssrc)
	buf := make([]byte, 512)
	start := time.Now()
	for try := 0; try < voiceAttempts; try++ {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if _, err := conn.Write(pkt); err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, err
		}
		until := time.Now().Add(voiceAttempt)
		for {
			conn.SetReadDeadline(until) //nolint:errcheck
			n, err := conn.Read(buf)
			if err != nil {
				if ctx.Err() != nil {
					return 0, ctx.Err()
				}
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break // send again
				}
				return 0, err
			}
			if isDiscoveryReply(buf[:n], ssrc) {
				return int(time.Since(start).Milliseconds()), nil
			}
			// Something else from that address: keep waiting for the answer.
		}
	}
	return 0, errVoiceNoAnswer
}
