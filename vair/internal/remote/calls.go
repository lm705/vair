package remote

import (
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// The page's calls. The bundled @wailsio/runtime posts every one of them to
// /wails/runtime; they go to Wails' own MessageProcessor, which finds the bound
// method in the process-wide registry — so nothing is wired method by method.
//
// Wails' HTTP transport is not used, because it passes on everything the
// native window may ask for: the computer's clipboard, its file dialogs, its
// windows, the end of the program. A page on another device may call the
// program's methods, and of those the ones services lists for it.

// The objects of the runtime protocol a page may address (objectNames in
// @wailsio/runtime).
const (
	objCall       = 0
	objCancelCall = 10
)

// webMethods are the ids of the methods a page may call; empty until
// SetMethods, and then nothing can be called.
var webMethods map[uint32]bool

// SetMethods says which methods a page may call, by their full names
// ("vair/internal/services.ConnService.State"). Called once, before the server
// can be started.
func SetMethods(names []string) {
	webMethods = make(map[uint32]bool, len(names))
	for _, n := range names {
		webMethods[methodID(n)] = true
	}
}

// methodID is the id Wails gives a bound method: the FNV-1a hash of its name.
func methodID(name string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return h.Sum32()
}

type fromWeb struct{}

// FromWeb reports whether a service method was called by a page on another
// device rather than by one of the program's own windows.
func FromWeb(ctx context.Context) bool { return ctx.Value(fromWeb{}) != nil }

const (
	// maxCallBody is one request: a whole call, or one chunk of a large one.
	// The runtime splits at 512 K characters, up to three bytes each.
	maxCallBody = 2 << 20
	// maxChunkedCall is a call put together from its chunks.
	maxChunkedCall = 64 << 20
	maxChunks      = 128
	// maxUploads is how many calls may be on their way in chunks at a time, and
	// uploadWithin how long one may take.
	maxUploads   = 4
	uploadWithin = 2 * time.Minute
	// bodyWithin is how long a request's body may take to arrive.
	bodyWithin = 60 * time.Second
)

// calls answers /wails/runtime.
type calls struct {
	run func(context.Context, *application.RuntimeRequest) (any, error)
	// ended is set once the server is told to stop. A request can be accepted
	// before that and arrive whole after it: a device that is being cut off
	// would still have been given the new key.
	ended interface{ Load() bool }

	mu      sync.Mutex
	uploads map[string]*upload
}

type upload struct {
	parts [][]byte
	left  int
	size  int
	since time.Time
}

func newCalls(ended interface{ Load() bool }) *calls {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &calls{
		run:     application.NewMessageProcessor(quiet).HandleRuntimeCallWithIDs,
		ended:   ended,
		uploads: map[string]*upload{},
	}
}

func (c *calls) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A browser names the page a POST comes from. Another site cannot read our
	// answers, but its request would carry the cookie: "same site" does not
	// look at the port, so any page this computer serves counts as ours.
	from, err := url.Parse(r.Header.Get("Origin"))
	if r.Method != http.MethodPost || err != nil || from.Host == "" || from.Host != r.Host {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyWithin))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCallBody))
	if err != nil {
		http.Error(w, "the request did not arrive", http.StatusBadRequest)
		return
	}
	_ = rc.SetReadDeadline(time.Time{})
	if id := r.Header.Get("x-wails-chunk-id"); id != "" {
		index, err1 := strconv.Atoi(r.Header.Get("x-wails-chunk-index"))
		total, err2 := strconv.Atoi(r.Header.Get("x-wails-chunk-total"))
		if err1 != nil || err2 != nil {
			http.Error(w, "not a chunk", http.StatusBadRequest)
			return
		}
		var ok bool
		if body, ok = c.chunk(id, index, total, body); !ok {
			http.Error(w, "the call is too large", http.StatusRequestEntityTooLarge)
			return
		}
		if body == nil {
			return // more to come
		}
	}
	if c.ended.Load() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	c.answer(w, r, body)
}

// chunk keeps one piece of a large call. It returns the whole call with the
// last piece, nil before that, and false when the call is refused.
func (c *calls) chunk(id string, index, total int, part []byte) ([]byte, bool) {
	if total < 1 || total > maxChunks || index < 0 || index >= total {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, u := range c.uploads {
		if time.Since(u.since) > uploadWithin {
			delete(c.uploads, k)
		}
	}
	u := c.uploads[id]
	if u == nil {
		if len(c.uploads) >= maxUploads {
			return nil, false
		}
		u = &upload{parts: make([][]byte, total), left: total, since: time.Now()}
		c.uploads[id] = u
	}
	u.size += len(part)
	if len(u.parts) != total || u.parts[index] != nil || len(part) == 0 || u.size > maxChunkedCall {
		delete(c.uploads, id)
		return nil, false
	}
	u.parts[index] = part
	if u.left--; u.left > 0 {
		return nil, true
	}
	delete(c.uploads, id)
	whole := make([]byte, 0, u.size)
	for _, p := range u.parts {
		whole = append(whole, p...)
	}
	return whole, true
}

// answer runs a call and writes its result the way Wails' own transport does.
func (c *calls) answer(w http.ResponseWriter, r *http.Request, body []byte) {
	var call struct {
		Object *int            `json:"object"`
		Method int             `json:"method"`
		Args   json.RawMessage `json:"args"`
	}
	if json.Unmarshal(body, &call) != nil || call.Object == nil {
		http.Error(w, "not a call", http.StatusBadRequest)
		return
	}
	if !mayCall(*call.Object, call.Args) {
		http.Error(w, "this is done on the computer itself, not from the web interface", http.StatusForbidden)
		return
	}
	args := &application.Args{}
	_ = args.UnmarshalJSON(call.Args)
	res, err := c.run(context.WithValue(r.Context(), fromWeb{}, true), &application.RuntimeRequest{
		Object: *call.Object, Method: call.Method, Args: args,
	})
	kind, status, out := "application/json", http.StatusOK, []byte("{}")
	switch s, text := res.(string); {
	case err != nil:
		status = http.StatusUnprocessableEntity
		kind, out = "text/plain; charset=utf-8", []byte(err.Error())
		if ce := (*application.CallError)(nil); errors.As(err, &ce) {
			if b, jerr := json.Marshal(ce); jerr == nil {
				kind, out = "application/json", b
			}
		}
	case text:
		kind, out = "text/plain; charset=utf-8", []byte(s)
	case res != nil:
		if out, err = json.Marshal(res); err != nil {
			http.Error(w, "the answer cannot be sent", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

// mayCall reports whether a page may make this call.
func mayCall(object int, args json.RawMessage) bool {
	switch object {
	case objCancelCall:
		return true
	case objCall:
		// Read as the processor will read it. The page's bindings name methods by
		// id; a call by name is somebody else's.
		var o application.CallOptions
		return json.Unmarshal(args, &o) == nil && o.MethodName == "" && webMethods[o.MethodID]
	}
	return false
}
