package check

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"vair/mobile/internal/fetch"
	"vair/mobile/internal/keeper"
)

// SpeedBytes is how much a check of the speed downloads at most.
const SpeedBytes = 5_000_000

// SpeedURL is the desktop program's.
var SpeedURL = fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", SpeedBytes)

const (
	speedTime  = 6 * time.Second  // of the download itself
	speedStart = 10 * time.Second // before its first byte
	speedLeast = 64 << 10         // less than this says nothing of the speed
)

var errTooLittle = errors.New("too little came to tell the speed")

// Speed downloads a file through the server and returns megabits a second. A
// connection is slow at first whatever the server, so the first quarter is left
// out of the count when there is more.
func Speed(ctx context.Context, through fetch.Dial) (float64, error) {
	tr := fetch.Transport(through)
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	limit := time.AfterFunc(speedStart, cancel)
	defer limit.Stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, SpeedURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if ctx.Err() != nil {
		return 0, keeper.ErrNoAnswer
	}
	if err != nil {
		return 0, plain(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	limit.Reset(speedTime)
	return rate(io.LimitReader(resp.Body, SpeedBytes), time.Now)
}

// rate reads to the end, or to where the time was up, and tells the speed.
func rate(r io.Reader, now func() time.Time) (float64, error) {
	var all, early int64
	began := now()
	var later time.Time // the first quarter was in
	b := make([]byte, 32<<10)
	for {
		n, err := r.Read(b)
		all += int64(n)
		if later.IsZero() && all >= SpeedBytes/4 {
			early, later = all, now()
		}
		if err != nil {
			break
		}
	}
	if all < speedLeast {
		return 0, errTooLittle
	}
	end := now()
	if all-early < speedLeast { // hardly more than the first quarter
		early, later = 0, time.Time{}
	}
	if later.IsZero() {
		later = began
	}
	return float64(all-early) * 8 / 1e6 / max(end.Sub(later).Seconds(), 0.001), nil
}
