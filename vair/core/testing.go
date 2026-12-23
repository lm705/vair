package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// What a test measures, over a transport that goes through the server: the
// round trip and the download.

// stayPut answers a redirect with the redirect itself: the round trip is what
// is measured, not where it leads.
func stayPut(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// measurePing makes a request that brings the tunnel up, then pingRounds timed
// ones, and returns the shortest in ms.
func measurePing(ctx context.Context, tr *http.Transport) (int64, error) {
	url, client := currentPingURL(), &http.Client{Transport: tr, CheckRedirect: stayPut}
	ask := func(limit time.Duration) (int64, error) {
		ctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		// The address is checked when it is saved (validTestURL); one from before
		// that check can still be stored.
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return 0, fmt.Errorf("ping URL: %w", err)
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		ms := time.Since(start).Milliseconds()
		io.Copy(io.Discard, resp.Body) //nolint:errcheck — read out so that the connection serves the next round
		resp.Body.Close()
		return max(ms, 1), pingAnswerRefused(resp.StatusCode)
	}
	if _, err := ask(currentWarmupTimeout()); err != nil {
		return -1, fmt.Errorf("warmup: %w", err)
	}
	best, last := int64(-1), error(nil)
	for range pingRounds {
		ms, err := ask(currentPingTimeout())
		switch {
		case ctx.Err() != nil:
			return -1, ctx.Err()
		case err == nil:
			if best < 0 || ms < best {
				best = ms
			}
		case best > 0:
			return best, nil // measured already: the rounds left would only be waited out
		default:
			last = err
		}
	}
	if best < 0 {
		return -1, last
	}
	return best, nil
}

// pingAnswerRefused says why an answer to the ping does not count, nil when it
// does. Any answer used to: but a plain-http request the engine could not carry
// is answered by the engine itself — xray with 503, sing-box with 502, on the
// local proxy port, in a millisecond — so a configuration whose server never
// answered was shown alive with the fastest ping in the table. (An https ping
// address goes through CONNECT, which the engines accept before they dial, so
// a dead server fails the handshake there instead.) The line is the AUTO
// probe's: a 5xx is not a round trip through the tunnel.
func pingAnswerRefused(code int) error {
	if code >= 500 {
		return fmt.Errorf("the tunnel did not carry the request (HTTP %d)", code)
	}
	return nil
}

// minSpeedBytes is the least a speed is worked out from. A Shadowsocks server
// that refuses the relay can still end the request with a 200 and a few KB;
// over next to no time that made 200 MB/s of a 10 Mbit/s line.
const minSpeedBytes int64 = 256 * 1024

// bytesPerMB is the megabyte of the "MB/s" the table shows: 10^6 bytes. The
// figures were mebibytes (2^20), 4.6% below what the column claimed.
const bytesPerMB = 1e6

// round2 keeps the two decimals of a MB/s value that the table shows.
func round2(f float64) float64 { return math.Round(f*100) / 100 }

// withCacheBuster adds a parameter no two requests share, so that a cache on
// the way — the CDN's, a provider's — cannot answer in the file's place: the
// test has to measure a real transfer.
func withCacheBuster(u string) string {
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	return u + sep + "vcb=" + strconv.FormatInt(time.Now().UnixNano(), 10)
}

// testFileError is a speed test that ended because the test file's server
// answered with an HTTP error. The answer came back through the tunnel, so the
// configuration works — what failed is the file. The row says "no speed"
// rather than "failed", so "Delete failed" does not remove a working
// configuration because a public test file rate-limited a tab (HTTP 429) or
// was down. A 429 is also what measureSpeed falls back to the second URL on.
type testFileError struct{ code int }

func (e testFileError) Error() string { return fmt.Sprintf("HTTP %d", e.code) }

// testFileStatus returns the HTTP status a test file refused with, 0 if err is
// not such a refusal.
func testFileStatus(err error) int {
	var tf testFileError
	if errors.As(err, &tf) {
		return tf.code
	}
	return 0
}

// measureSpeed downloads the test file and returns MB/s, telling live what it
// is so far. When the file's own server refuses with a status the user listed
// (429 by default), the second file is tried, once. A failed connection and a
// slow answer are about the configuration, not the file, and stay the result.
func measureSpeed(ctx context.Context, tr *http.Transport, live func(float64)) (float64, error) {
	first := currentSpeedURL()
	mbps, err := timedDownload(ctx, tr, first, live)
	if err == nil || !speedFallbackOn(testFileStatus(err)) {
		return mbps, err
	}
	second := currentSpeedFallbackURL()
	if second == "" || second == first {
		return mbps, err
	}
	return timedDownload(ctx, tr, second, live)
}

// timedDownload reads one file for the length the settings give and returns MB/s. It
// ends with ctx, or five seconds after its time at the latest: a server that
// takes the connection and then sends nothing holds the test no longer.
func timedDownload(ctx context.Context, tr *http.Transport, url string, live func(float64)) (float64, error) {
	window := currentSpeedDuration()
	ctx, cancel := context.WithTimeout(ctx, window+5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", withCacheBuster(url), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", speedUserAgent)
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return 0, fmt.Errorf("connect: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, testFileError{resp.StatusCode}
	}
	buf := make([]byte, 64*1024)
	var total int64
	start := time.Now()
	rate := func(now time.Time) float64 {
		// A burst over a fast local hop can end within a millisecond.
		return round2(float64(total) / max(now.Sub(start).Seconds(), 0.001) / bytesPerMB)
	}
	for told := start; time.Since(start) < window; {
		n, err := resp.Body.Read(buf)
		total += int64(n)
		if now := time.Now(); live != nil && total > 0 && now.Sub(told) >= 400*time.Millisecond {
			live(rate(now))
			told = now
		}
		if err != nil {
			break
		}
	}
	mbps := rate(time.Now())
	switch {
	case total == 0:
		return 0, errors.New("no data received")
	case total < minSpeedBytes:
		return 0, fmt.Errorf("tiny response (%d B) — proxy relay closed early", total)
	}
	return mbps, nil
}

// How long a test of one configuration may take with the settings as they are:
// the engine's start, the request that brings the tunnel up, the timed rounds
// and, for a speed test, the download — for the exit IP, the check service's
// own 8 s. The engine is given no longer than this.
func pingTestBudget() time.Duration {
	return startupTimeout + currentWarmupTimeout() + currentPingTimeout()*time.Duration(pingRounds) + 3*time.Second
}

func speedTestBudget() time.Duration {
	return pingTestBudget() + currentSpeedDuration() + 7*time.Second
}

func exitTestBudget() time.Duration { return pingTestBudget() + 8*time.Second }
