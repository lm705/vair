// Package check asks a server what the user wants to know of it: how long it takes
// to answer, how fast it is, which address the sites see behind it, and which
// services open from there. Everything is asked through the server and in no other
// way; how to get through it is the caller's to say.
package check

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"vair/mobile/internal/fetch"
	"vair/mobile/internal/keeper"
)

// Pages are what the server is asked for. The second one goes out when the first is
// late or fails: a server may be fine and only have no way to one of them.
var Pages = []string{
	"https://www.gstatic.com/generate_204",
	"https://cp.cloudflare.com/generate_204",
}

const (
	askTimeout = 10 * time.Second
	askSecond  = 3 * time.Second
	askRounds  = 2 * time.Second // for the round trip, once there is an answer
)

// Delay has a server fetch the pages until one answers, and returns the round
// trip in milliseconds.
func Delay(ctx context.Context, through fetch.Dial) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()

	type answer struct {
		ms  int64
		err error
	}
	answers := make(chan answer, len(Pages))
	next, left := 0, 0
	more := func() {
		if next == len(Pages) {
			return
		}
		page := Pages[next]
		next++
		left++
		go func() {
			ms, err := round(ctx, through, page)
			answers <- answer{ms, err}
		}()
	}
	more()
	late := time.After(askSecond)
	var err error
	for left > 0 {
		select {
		case <-late:
			more()
		case a := <-answers:
			left--
			if a.err == nil {
				return a.ms, nil
			}
			if err == nil {
				err = a.err
			}
			more()
		}
	}
	return 0, err
}

// round asks for a page. The first answer proves that the server works, and has
// the handshakes in its time. What is returned is the round trip: the shortest
// of the answers that follow on the same connection.
func round(ctx context.Context, through fetch.Dial, page string) (int64, error) {
	tr := &http.Transport{DialContext: through}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	once := func(ctx context.Context) (int64, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
		if err != nil {
			return 0, err
		}
		began := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return 0, plain(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		if resp.StatusCode >= 500 {
			return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return max(time.Since(began).Milliseconds(), 1), nil
	}
	ms, err := once(ctx)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, askRounds)
	defer cancel()
	for range 2 {
		again, err := once(ctx)
		if err != nil {
			break
		}
		ms = min(ms, again)
	}
	return ms, nil
}

// plain is an error of a request without the page's address, or ErrNoAnswer when
// it says no more than that.
func plain(err error) error {
	var late net.Error
	var wrapped *url.Error
	switch {
	case errors.As(err, &late) && late.Timeout(),
		errors.Is(err, io.EOF), errors.Is(err, io.ErrClosedPipe): // how xray ends what it cannot carry
		return keeper.ErrNoAnswer
	case errors.As(err, &wrapped):
		return wrapped.Err
	}
	return err
}
