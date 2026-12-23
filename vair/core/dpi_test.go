package core

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"vair/helper/api"
)

func TestDPIManifestURLsAreHTTPS(t *testing.T) {
	if len(dpiManifestURLs) == 0 {
		t.Fatal("no bundle mirror is configured")
	}
	for _, u := range dpiManifestURLs {
		if !strings.HasPrefix(u, "https://") {
			t.Errorf("bundle mirror is not https: %s", u)
		}
	}
}

// dpiChannel serves files as the sets' channel, in place of the real one: first
// a mirror that answers every address with a page of its own, as a network that
// blocks the site does, then the live one.
func dpiChannel(t *testing.T, files map[string]string) *[]string {
	t.Helper()
	var mu sync.Mutex
	asked := &[]string{}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>this site is blocked</html>")) //nolint:errcheck
	}))
	live := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		*asked = append(*asked, r.URL.Path)
		mu.Unlock()
		if body, ok := files[r.URL.Path]; ok {
			w.Write([]byte(body)) //nolint:errcheck
			return
		}
		http.NotFound(w, r)
	}))
	for k, v := range files {
		files[k] = strings.ReplaceAll(v, "LIVE", live.URL)
	}
	oldURLs, oldClient := dpiManifestURLs, dpiChannelClient
	dpiManifestURLs = []string{"https://127.0.0.1:1/zapret.json", page.URL + "/zapret.json", live.URL + "/zapret.json"}
	dpiChannelClient = func(time.Duration) *http.Client { return live.Client() }
	t.Cleanup(func() {
		dpiManifestURLs, dpiChannelClient = oldURLs, oldClient
		page.Close()
		live.Close()
	})
	return asked
}

func channelSets(version, more string) map[string]string {
	return map[string]string{
		"/zapret.json":     `{"version":"` + version + `","lua_compat":6,` + more + `"archive_url":"LIVE/zapret.tar.gz"}`,
		"/zapret.json.sig": base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
		"/zapret.tar.gz":   "the archive",
	}
}

// The manifest is taken with the signature beside it, past a mirror that is
// dead and one that answers with a page of its own.
func TestTheSetsAreTakenFromTheMirrorThatHasThem(t *testing.T) {
	asked := dpiChannel(t, channelSets("2026.12.02", ""))
	b, err := fetchDPIBundle("2026.12.01")
	if err != nil {
		t.Fatal(err)
	}
	if b == nil || b.version != "2026.12.02" || string(b.archive) != "the archive" || len(b.sig) != 88 {
		t.Fatalf("fetched %+v", b)
	}
	if want := []string{"/zapret.json", "/zapret.json.sig", "/zapret.tar.gz"}; !slices.Equal(*asked, want) {
		t.Errorf("asked for %v, want %v", *asked, want)
	}

	// Not newer: the archive is not downloaded at all.
	if b, err := fetchDPIBundle("2026.12.02"); b != nil || err != nil {
		t.Errorf("the installed version was fetched again: %+v %v", b, err)
	}
}

// Checking for newer sets leaves a running bypass alone unless there are some
// to install.
func TestAnUpdateOfTheSetsTouchesTheBypassOnlyToInstall(t *testing.T) {
	f := withDPIHelper(t)
	withProxySettings(t, func(s *AppSettings) { s.DPIServices = []string{"youtube"} })
	if err := SetDPIEnabled(true); err != nil {
		t.Fatal(err)
	}
	seen := func() (starts, bundles int, running bool) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.starts), f.bundles, f.running
	}
	files := channelSets("2026.12.02", "")
	delete(files, "/zapret.tar.gz")
	dpiChannel(t, files)
	if _, err := UpdateDPIBundle(); err == nil {
		t.Error("an archive that is not there was installed")
	}
	if n, b, on := seen(); n != 1 || b != 0 || !on {
		t.Errorf("a failed download touched the engine: %d starts, %d bundles, running %v", n, b, on)
	}

	dpiChannel(t, channelSets("2026.12.02", `"min_vair":"99.0.0",`))
	if _, err := UpdateDPIBundle(); err == nil || !strings.Contains(err.Error(), "99.0.0") {
		t.Errorf("sets for a newer Vair: %v", err)
	}
	if n, b, on := seen(); n != 1 || b != 0 || !on {
		t.Errorf("sets for a newer Vair touched the engine: %d starts, %d bundles, running %v", n, b, on)
	}

	// Newer sets: the engine is started again, on them.
	dpiChannel(t, channelSets("2026.12.02", ""))
	up, err := UpdateDPIBundle()
	if err != nil || !up.Updated || up.Version != "2026.12.02" {
		t.Fatalf("update: %+v %v", up, err)
	}
	if n, b, on := seen(); n != 2 || b != 1 || !on {
		t.Errorf("after the update: %d starts, %d bundles, running %v; want the engine started again on the new sets", n, b, on)
	}

	// Sets the service refuses leave the bypass on the old ones.
	f.set(func() {
		f.refuse = func(r *api.Request) string {
			if r.Op == api.OpPutDPIBundle {
				f.set(func() { f.running = false })
				return "the DPI bundle could not be verified"
			}
			return ""
		}
	})
	dpiChannel(t, channelSets("2026.12.03", ""))
	if up, err := UpdateDPIBundle(); err == nil || up.Updated || up.Version != "2026.12.01" {
		t.Errorf("refused sets: %+v %v", up, err)
	}
	if n, _, on := seen(); n != 3 || !on {
		t.Errorf("after refused sets: %d starts, running %v; want the bypass back on", n, on)
	}
}
