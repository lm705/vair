package core

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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

// TestFetchDPIManifest checks the fetch fetches the manifest and then its
// signature from beside it, and falls through a dead mirror to a live one.
func TestFetchDPIManifest(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		switch r.URL.Path {
		case "/zapret.json":
			w.Write([]byte(`{"version":"2026.10.24"}`)) //nolint:errcheck
		case "/zapret.json.sig":
			w.Write([]byte("c2ln")) //nolint:errcheck
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	old := dpiManifestURLs
	dpiManifestURLs = []string{"https://127.0.0.1:1/zapret.json", srv.URL + "/zapret.json"}
	defer func() { dpiManifestURLs = old }()

	man, sig, err := fetchDPIManifest()
	if err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	if !strings.Contains(string(man), "2026.10.24") {
		t.Errorf("manifest not returned: %s", man)
	}
	if string(sig) != "c2ln" {
		t.Errorf("signature not returned: %q", sig)
	}
	// The live mirror was asked for the manifest and then the signature beside it.
	if len(asked) < 2 || asked[0] != "/zapret.json" || asked[1] != "/zapret.json.sig" {
		t.Fatalf("expected /zapret.json then /zapret.json.sig, got %v", asked)
	}
}
