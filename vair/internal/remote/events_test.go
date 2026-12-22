package remote

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The event stream carries the events and, when there are none, a sign of life
// the page can see: a comment is invisible to it, and without one a stream that
// died in silence looks like a quiet one.
func TestTheEventStreamShowsThatItIsAlive(t *testing.T) {
	old := streamPingEvery
	streamPingEvery = 20 * time.Millisecond
	defer func() { streamPingEvery = old }()
	hub := &sseHub{clients: map[chan []byte]struct{}{}}
	srv := httptest.NewServer(http.HandlerFunc(hub.serve))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	hub.broadcast([]byte(`{"name":"x"}`))
	var sawPing, sawEvent bool
	for sc := bufio.NewScanner(resp.Body); !(sawPing && sawEvent) && sc.Scan(); {
		switch l := sc.Text(); {
		case l == "event: ping":
			// An event with no data is not delivered to the page at all.
			if !sc.Scan() || !strings.HasPrefix(sc.Text(), "data: ") {
				t.Fatalf("a ping without data: %q", sc.Text())
			}
			sawPing = true
		case l == `data: {"name":"x"}`:
			sawEvent = true
		}
	}
	if !sawPing || !sawEvent {
		t.Errorf("ping seen: %v, event seen: %v", sawPing, sawEvent)
	}
}
