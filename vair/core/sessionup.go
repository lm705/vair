package core

import (
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// The program's own downloads, and when they happen.
//
// Vair fetches a few things for itself: the SOURCES list, the routing lists
// (rule sets and the user's blocklist URLs) and the update manifest. Each of
// these used to go out when the program started or a connection was being
// built — before there was a tunnel, from the machine's real address, with the
// names resolved by the provider's resolver, and with the kill-switch letting
// this process through on purpose so a reconnect can work. A capture of a cold
// start showed the GitHub and mirror requests every time, the update check
// once more for every window and web page that opened the interface.
//
// Now they wait for a tunnel when they can: whatever has a copy on disk uses
// that copy, and the refresh goes out once a session has been checked to carry
// traffic — through it. Only what cannot be done without (an empty SOURCES list
// on a first start, a rule set that has never been downloaded) still goes out
// directly, and a user's own click (RELOAD, "Check for updates") is the user's.

// ownHTTPClient is the client for those downloads. With a proxy session up it
// goes through the session's source-fetch port, which is pinned to the proxy
// outbound and so rides the tunnel in every routing mode; a TUN session
// carries this process anyway. No keep-alive: these are one-off requests, and
// a connection kept open from before a session goes on using the physical
// adapter once the tunnel is up — the capture showed one closing there, mid
// session, which the kill-switch allows because it is this program's.
func ownHTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{DisableKeepAlives: true}
	if pu := ownProxyURL(state.conn.snap()); pu != nil {
		tr.Proxy = http.ProxyURL(pu)
	}
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: ownRedirect}
}

// errPlainRedirect is shown under the source, in the interface language (see
// srcErrText in reasons.ts).
var errPlainRedirect = errors.New("the server redirects to an address without encryption (http)")

// ownRedirect follows a redirect of one of those downloads as a browser would,
// with two differences. From https to http it does not: whoever is on the way
// would read the list and could answer with servers of their own. And the next
// server is not told the address it was reached from — in a subscription that
// is the access key, and Go puts it whole into Referer.
func ownRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errPlainRedirect
	}
	req.Header.Del("Referer")
	return nil
}

// ownTrafficTunnelled reports whether a request of this program's would ride a
// tunnel right now.
func ownTrafficTunnelled() bool {
	return state.conn.snap().Status == ConnConnected
}

var (
	deferredMu    sync.Mutex
	deferredLists = map[string]string{} // file -> address, see refreshList
	// sourcesDeferred is set when the SOURCES list was not refreshed at start
	// because it already had configurations; the first session refreshes it.
	sourcesDeferred atomic.Bool

	autoUpdateOnce sync.Once
	autoUpdate     atomic.Value // UpdateInfo, once the automatic check has run
)

func deferList(path, url string) {
	deferredMu.Lock()
	deferredLists[path] = url
	deferredMu.Unlock()
}

// afterSessionUp runs what was put off until there is a tunnel. Called once a
// session has been checked to carry traffic; in the background, so nothing
// here holds the connection up. Rule sets first (the next connection's
// configuration), then SOURCES, then — once per run of the program — the
// update check.
var afterSessionUp = func() {
	go func() {
		deferredMu.Lock()
		lists := deferredLists
		deferredLists = map[string]string{}
		deferredMu.Unlock()
		for path, url := range lists {
			refreshList(path, url)
		}
		if sourcesDeferred.CompareAndSwap(true, false) {
			refreshSourcesDeferred()
		}
		autoUpdateOnce.Do(func() {
			info := CheckForUpdate()
			autoUpdate.Store(info)
			if info.Notify {
				state.broadcast(SSEEvent{Type: "update_available", Payload: info})
			}
		})
	}()
}

// PendingUpdate is what the automatic update check found, for a window opened
// after it ran; the zero value before it has.
func PendingUpdate() UpdateInfo {
	if v, ok := autoUpdate.Load().(UpdateInfo); ok {
		return v
	}
	return UpdateInfo{Current: appVersion}
}
