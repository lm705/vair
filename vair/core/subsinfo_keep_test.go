package core

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A source that fails to load keeps its configurations in the tab, and with
// them what it said about itself the last time it loaded — its title, traffic
// and expiry — with the error added. The description above the table used to
// vanish while the configurations it described were still there.
func TestAFailedSourceKeepsItsLastDescription(t *testing.T) {
	const tab = "subs-keep-test"
	withScratchTab(t, tab)

	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Profile-Title", "My VPN")
		w.Header().Set("Subscription-Userinfo", "upload=1; download=2; total=1000; expire=2000000000")
		fmt.Fprint(w, "vless://11111111-1111-1111-1111-111111111111@10.0.0.1:443?type=tcp&security=none#A\n")
	}))
	defer srv.Close()

	fetchTabURLs(tab, []string{srv.URL}, nil)
	subs := tabSubs(tab)
	if len(subs) != 1 || subs[0].Title != "My VPN" || subs[0].Error != "" {
		t.Fatalf("after a good fetch: %+v", subs)
	}

	fail.Store(true)
	fetchTabURLs(tab, []string{srv.URL}, nil)
	subs = tabSubs(tab)
	if len(subs) != 1 {
		t.Fatalf("after a failed fetch: %d records", len(subs))
	}
	if s := subs[0]; s.Title != "My VPN" || s.Total != 1000 || s.Expire != 2000000000 || s.Error == "" {
		t.Fatalf("after a failed fetch the record is %+v — want the last title, traffic and expiry, and the error", s)
	}
	if n := len(indicesOf(tab)); n != 1 {
		t.Fatalf("the tab holds %d configs after the failed fetch, want the 1 it had", n)
	}
}
