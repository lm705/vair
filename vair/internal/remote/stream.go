package remote

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// The program's events as Server-Sent Events: what the native window is pushed
// over its own bridge, a browser reads from /wails/events.

// streamPingEvery is the longest an event stream stays silent.
var streamPingEvery = 10 * time.Second

// streamWriteWithin is how long a page may take to accept what is written to
// it. A phone that left the network accepts nothing and says nothing: without a
// limit its stream was held until the system gave the connection up, a quarter
// of an hour later.
const streamWriteWithin = 20 * time.Second

// resync tells a page that it missed events and has to ask for everything
// again. remote.ts raises the same event itself after a gap in the stream.
var resync = []byte(`{"name":"remote_resync","data":null}`)

type sseHub struct {
	mu      sync.Mutex
	clients map[*sseClient]struct{}
}

type sseClient struct {
	ch chan []byte
	// lost: events were dropped because the page did not keep up. It is told so
	// once it has read what is waiting for it.
	lost atomic.Bool
}

func newHub() *sseHub { return &sseHub{clients: map[*sseClient]struct{}{}} }

// Emit fans a core event out to every connected SSE client, shaped like a
// Wails event ({name,data}) so the browser shim can hand it straight to
// window._wails.dispatchWailsEvent. No-op when nothing is connected.
func Emit(event string, data any) {
	if !remoteHub.hasClients() {
		return
	}
	b, err := json.Marshal(struct {
		Name string `json:"name"`
		Data any    `json:"data"`
	}{event, data})
	if err != nil {
		return
	}
	remoteHub.broadcast(b)
}

func (h *sseHub) hasClients() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients) > 0
}

func (h *sseHub) add() *sseClient {
	c := &sseClient{ch: make(chan []byte, 256)}
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
	return c
}

func (h *sseHub) remove(c *sseClient) {
	h.mu.Lock()
	if _, ok := h.clients[c]; ok {
		delete(h.clients, c)
		close(c.ch)
	}
	h.mu.Unlock()
}

func (h *sseHub) closeAll() {
	h.mu.Lock()
	for c := range h.clients {
		delete(h.clients, c)
		close(c.ch)
	}
	h.mu.Unlock()
}

func (h *sseHub) broadcast(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		select {
		case c.ch <- b:
		default: // a slow page: it asks again later, the program does not wait
			c.lost.Store(true)
		}
	}
}

func (h *sseHub) serve(w http.ResponseWriter, r *http.Request) {
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	c := h.add()
	defer h.remove(c)

	rc := http.NewResponseController(w)
	send := func(s string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(streamWriteWithin))
		if _, err := io.WriteString(w, s); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	// A retry hint + an initial comment so EventSource considers the stream open.
	if !send("retry: 2000\n: connected\n\n") {
		return
	}

	// An event of its own, not a comment: the page has to see it to know that
	// the stream is alive (remote.ts, STREAM_SILENT_MS).
	ping := time.NewTicker(streamPingEvery)
	defer ping.Stop()
	for {
		select {
		case b, ok := <-c.ch:
			if !ok || !send("data: "+string(b)+"\n\n") {
				return
			}
		case <-ping.C:
			if !send("event: ping\ndata: 1\n\n") {
				return
			}
		case <-r.Context().Done():
			return
		}
		if len(c.ch) == 0 && c.lost.Swap(false) && !send("data: "+string(resync)+"\n\n") {
			return
		}
	}
}
