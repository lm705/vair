// Package remote serves the web interface: the same UI the desktop window
// shows, over HTTP on the local network, so a phone or another computer can
// drive a running Vair.
//
// Access is a single secret key. Nearly everything the desktop UI can do can be
// done here, which is why the key is treated as a credential rather than a
// convenience — see server.ServeHTTP.
package remote

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vair/core"
	"vair/internal/osutil"
	"vair/internal/shell"
)

// Remote control over the LAN: an opt-in HTTP + SSE server, in the SAME process
// as the desktop app, that serves the exact same embedded frontend to a phone or
// another browser on the network. Because it shares this process it controls the
// running instance (same core state, same connection) — not a second copy.
//
// How the unchanged frontend works in a plain browser:
//   - Config calls: the bundled @wailsio/runtime posts every Call.ByID to
//     `<origin>/wails/runtime`, and they reach the SAME bound services (calls.go).
//   - Events: the webview normally pushes them via injected IPC, which a browser
//     doesn't get. Instead we stream them as Server-Sent Events on /wails/events;
//     a tiny client shim (main.tsx) feeds each one to window._wails
//     .dispatchWailsEvent, which drives the existing Events.On listeners.
//
// Security: bound to all interfaces (so the phone can reach it), it answers only
// devices on the computer's local networks (near.go) and only with a random
// per-install token — the first request must carry ?key=<token>, after which an
// auth cookie carries it — and does for them what concerns Vair, not the
// computer (calls.go). Disabled by default.

var (
	// applyMu lets one change of the server through at a time. A new port and a
	// new key, asked for from two windows, each stop what runs and start anew,
	// and the firewall rule the first one removes is the one the second has just
	// made. It is held across the firewall call, which can take seconds, so
	// nothing that only asks for the state waits for it.
	applyMu sync.Mutex

	ruleMade bool // the firewall rule is there; guarded by applyMu

	remoteMu     sync.Mutex // guards the two below
	remoteServer *server
	// listenErr is why the server is not running although it is switched on,
	// "" otherwise. The settings screen shows it under the port: a server that
	// could not start used to leave a link and a QR code there that led
	// nowhere, with the reason only on stderr.
	listenErr string
)

// server is one run of the web interface: on one port, with one key.
type server struct {
	http  *http.Server
	ln    net.Listener
	token string
	hub   *sseHub
	next  *http.ServeMux // what a request with the key gets
	ended atomic.Bool    // told to stop: whoever is still connected gets nothing more
}

// closeWithin is how long requests already accepted may take to finish once
// the server is told to stop. One of them can be the very request that asked
// for the stop — a new key or another port, from the web page itself — and its
// answer is what tells the page how to go on.
const closeWithin = 10 * time.Second

// close frees the port at once and ends the rest behind the caller's back.
func (s *server) close() {
	_ = s.ln.Close()
	s.ended.Store(true)
	// The event streams end only when told to: left open, they kept Shutdown
	// waiting for its whole time.
	s.hub.closeAll()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), closeWithin)
		defer cancel()
		if s.http.Shutdown(ctx) != nil {
			_ = s.http.Close()
		}
	}()
}

// current is the server that runs now, or nil.
func current() *server {
	remoteMu.Lock()
	defer remoteMu.Unlock()
	return remoteServer
}

// Status reports whether the server is accepting connections and, when it
// was asked to and is not, why.
func Status() (listening bool, reason string) {
	remoteMu.Lock()
	defer remoteMu.Unlock()
	return remoteServer != nil, listenErr
}

// setServer records what runs now, or why nothing does.
func setServer(s *server, why string) {
	remoteMu.Lock()
	remoteServer, listenErr = s, why
	remoteMu.Unlock()
	tellWindows()
}

// tellWindows has an open settings screen ask for the state and the key again.
// Only the native windows hear it: a page that has just been cut off must not.
func tellWindows() {
	if app := shell.App(); app != nil {
		app.Event.Emit("remote_update", nil)
	}
}

const remoteCookie = "vair_remote"

// start brings the server up (idempotent). Called when the setting is enabled
// and at startup if it was left on, with applyMu held.
func start() {
	if on, _ := Status(); on {
		return
	}
	token := core.EnsureRemoteToken()
	if uiAssets == nil {
		log.Print("remote: no frontend to serve — SetAssets was never called")
		return
	}
	port := Port()
	// Before listening, or Windows asks its own question about a program that
	// listens. Best-effort; harmless when the firewall is off.
	shell.EnsureFirewallRule(port)
	ruleMade = true

	// Listen on the IPv4 wildcard EXPLICITLY. &http.Server{Addr: ":port"} binds
	// the IPv6 wildcard (`::`) in dual-stack mode; on Windows with several
	// adapters (Ethernet + Radmin/Tailscale + IPv6) that has been flaky for
	// inbound IPv4 from a phone on the LAN, while the PC's own loopback test to
	// its LAN IP still succeeds — masking the problem. tcp4/0.0.0.0 accepts every
	// IPv4 interface with no dual-stack ambiguity.
	ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		setServer(nil, whyNotListening(port, err))
		core.LogEvent("error", "web interface: cannot listen on port %d: %v", port, err)
		removeRule()
		return
	}
	srv := newServer(ln, token, uiAssets)
	setServer(srv, "")
	go srv.serve()
	// The key is deliberately NOT logged. It is a full-control credential —
	// every binding is callable with it — and this line goes to stderr, which on
	// a desktop session means the system journal. The complete link, with the
	// key and a QR beside it, is in Settings.
	if ips := LocalIPv4s(); len(ips) > 0 {
		log.Printf("remote: listening — http://%s:%d/ (key in Settings)", ips[0], port)
	} else {
		log.Printf("remote: listening on 0.0.0.0:%d (key in Settings)", port)
	}
}

// newServer is the web interface for ln, answering to token.
func newServer(ln net.Listener, token string, ui fs.FS) *server {
	s := &server{ln: &nearListener{Listener: ln}, token: token, hub: newHub(), next: http.NewServeMux()}
	s.http = &http.Server{
		Handler: s,
		// Before the key is known to be right a connection gets this long to ask
		// for something: held open without limit, a few hundred of them were
		// enough to keep the program busy.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	fileServer := http.FileServer(http.FS(ui))
	s.next.Handle("/wails/runtime", newCalls(&s.ended))
	s.next.HandleFunc("/wails/events", s.hub.serve)
	s.next.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if isIndexRequest(r.URL.Path) {
			serveRemoteIndex(w, r, ui)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
	return s
}

// serve answers requests until the server is closed.
func (s *server) serve() {
	err := s.http.Serve(s.ln)
	remoteMu.Lock()
	byItself := remoteServer == s // stop takes it out before closing it
	if byItself {
		remoteServer, listenErr = nil, "the server stopped; the log says why"
	}
	remoteMu.Unlock()
	if byItself {
		core.LogEvent("error", "web interface: the server stopped: %v", err)
		s.close()
		tellWindows()
	}
}

// Port is the web-interface port in effect: the VAIR_REMOTE_PORT env override wins,
// then the Settings value, then core.WebPort() (19876, the 1.10 port). The
// override/setting matter when the 1.10 release is still running on 19876 on
// the same machine.
func Port() int {
	if v := os.Getenv("VAIR_REMOTE_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 {
			return n
		}
	}
	if p := core.RemotePortSetting(); p > 0 {
		return p
	}
	return core.WebPort()
}

// whyNotListening is a refused port in the words the settings screen knows.
func whyNotListening(port int, err error) string {
	switch {
	case osutil.PortTaken(err):
		return fmt.Sprintf("port %d is taken by another program", port)
	case osutil.BindRefusedBySystem(err):
		return fmt.Sprintf("port %d is refused by the system", port)
	}
	return "the server did not start; the log says why"
}

// Restart applies a port/token change: the running server binds the
// old port and its auth middleware holds the old token in a closure, so both
// changes need a stop + fresh start (no-op parts are cheap/idempotent).
func Restart() {
	applyMu.Lock()
	defer applyMu.Unlock()
	stop()
	apply()
}

// ApplySetting starts or stops the server to match the current setting.
func ApplySetting() {
	applyMu.Lock()
	defer applyMu.Unlock()
	apply()
}

// apply is ApplySetting with applyMu held.
// VAIR_REMOTE_FORCE=1 forces the server on regardless (headless / testing).
func apply() {
	enabled, _ := core.RemoteConfig()
	if os.Getenv("VAIR_REMOTE_FORCE") == "1" {
		enabled = true
	}
	if enabled {
		start()
	} else {
		stop()
	}
}

// stop shuts the server down (idempotent), with applyMu held.
func stop() {
	remoteMu.Lock()
	srv := remoteServer
	remoteServer, listenErr = nil, ""
	remoteMu.Unlock()
	if srv != nil {
		srv.close()
	}
	removeRule()
}

// removeRule takes back the firewall rule start made, with applyMu held.
func removeRule() {
	if ruleMade {
		shell.RemoveFirewallRule()
		ruleMade = false
	}
}

// uiAssets is the built frontend, handed over by main at startup — //go:embed
// cannot name frontend/dist from in here.
var uiAssets fs.FS

// SetAssets gives this package the frontend to serve. Called once, before the
// server can be started.
func SetAssets(f fs.FS) { uiAssets = f }

// sameSecret compares two credentials without leaking where they diverge.
func sameSecret(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// pagePolicy is what the page may load and who may show it: everything from
// this server, nothing from elsewhere, and in nobody's frame. The styles are
// React's, the pictures the background and the QR codes.
var pagePolicy = "default-src 'self'; script-src 'self' '" + scriptHash(remoteMarkerJS) + "'; " +
	"style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func scriptHash(js string) string {
	sum := sha256.Sum256([]byte(js))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

// ServeHTTP lets a request through with the key: in the link (?key=), which
// gets an auth cookie, or in that cookie.
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", pagePolicy)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")

	index := isIndexRequest(r.URL.Path)
	key := ""
	if index {
		key = r.URL.Query().Get("key")
	}
	// Constant time: the comparison is against a secret, and a byte-by-byte
	// one answers a little faster the earlier it differs.
	ok := key != "" && sameSecret(key, s.token)
	for _, c := range r.CookiesNamed(remoteCookie) {
		ok = ok || sameSecret(c.Value, s.token)
	}
	if !ok || s.token == "" || s.ended.Load() {
		refuse(w, index)
		return
	}
	if index {
		// Again with every opening: the 30 days count from the last one.
		http.SetCookie(w, &http.Cookie{
			Name: remoteCookie, Value: s.token, Path: "/",
			HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 30 * 24 * 3600,
		})
	}
	if key != "" {
		// The key does not stay in the address bar and the history, where it is
		// read over a shoulder, synced to other devices and sent with a shared
		// link.
		h.Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.next.ServeHTTP(w, r)
}

// refusal is what a browser without the key is shown.
const refusal = `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
	`<title>Vair</title></head><body style="font:16px sans-serif;margin:2em;max-width:40em">` +
	`<p>This link has no valid key. Open the link or the QR code from Vair on the computer: Settings → Remote access.</p>` +
	`<p lang="ru">В ссылке нет действующего ключа. Откройте ссылку или QR-код из Vair на компьютере: Настройки → Удалённый доступ.</p>` +
	`</body></html>`

func refuse(w http.ResponseWriter, page bool) {
	if !page {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, refusal)
}

// LocalIPv4s returns the machine's non-loopback IPv4 addresses (for the
// "open on your phone" URL in Settings), REAL home-LAN ranges first: a PC with
// Radmin VPN (26.0.0.0/8), Hamachi (25/8), Tailscale (100.64/10) or other
// virtual adapters otherwise gets one of those as [0] — an address the phone's
// Wi-Fi can't reach. Link-local 169.254.* (APIPA) is dropped entirely.
//
// The tunnel's own address is left out: while the TUN mode is on it was offered
// for the link like any other, and it leads nowhere from another device.
func LocalIPv4s() []string {
	var out []string
	ifcs, err := net.Interfaces()
	if err != nil {
		return out
	}
	rank := func(ip net.IP) int {
		switch {
		case ip[0] == 192 && ip[1] == 168:
			return 0 // typical home router LAN
		case ip[0] == 10:
			return 1
		case ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31:
			return 2
		default:
			return 3 // virtual/VPN adapters (26.x Radmin, 25.x Hamachi, 100.64+ CGNAT…)
		}
	}
	for _, ifc := range ifcs {
		if ifc.Flags&net.FlagUp == 0 || isOwnTunnel(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.IsLoopback() {
				continue
			}
			v4 := ipnet.IP.To4()
			if v4 == nil || (v4[0] == 169 && v4[1] == 254) {
				continue
			}
			out = append(out, v4.String())
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return rank(net.ParseIP(out[i]).To4()) < rank(net.ParseIP(out[j]).To4())
	})
	return out
}

// isOwnTunnel says whether an adapter is Vair's: "vair-<number>" on Windows, a
// fixed name on Linux.
func isOwnTunnel(name string) bool { return strings.HasPrefix(strings.ToLower(name), "vair") }

// ── remote-mode marker ────────────────────────────────────────────────────────
//
// The frontend has to know whether it is running inside the native window or in
// a browser over the LAN: native window controls, the tray and second windows
// only exist in the former. It used to infer this from the presence of the
// WebView2 bridge (window.chrome.webview), which is a WINDOWS-ONLY object — so
// on Linux the native app decided it was a remote browser and hid its own window
// controls, opened a redundant event stream and branched wrongly everywhere else.
//
// The signal is now explicit and set by the only party that actually knows: the
// remote server stamps the pages IT serves. Anything without the stamp is the
// native window, on every platform.
const (
	remoteMarkerJS = `window.__VAIR_REMOTE__=true`
	remoteMarker   = "<script>" + remoteMarkerJS + "</script>"
)

func isIndexRequest(p string) bool {
	return p == "/" || p == "/index.html"
}

// serveRemoteIndex sends index.html with the marker injected. It falls back to
// the untouched file if anything is unexpected — a missing marker degrades to
// the old behaviour rather than a blank page.
func serveRemoteIndex(w http.ResponseWriter, r *http.Request, dist fs.FS) {
	raw, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	html := string(raw)
	if i := strings.Index(html, "<head>"); i >= 0 {
		html = html[:i+len("<head>")] + remoteMarker + html[i+len("<head>"):]
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "index.html", time.Time{}, strings.NewReader(html))
}
