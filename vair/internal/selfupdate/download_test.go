package selfupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What is left on the disk after a download is a checked build or nothing.
func TestOnlyACheckedDownloadStays(t *testing.T) {
	oldMax, oldStall := maxDownload, stallLimit
	defer func() { maxDownload, stallLimit = oldMax, oldStall }()
	maxDownload, stallLimit = 1000, 200*time.Millisecond

	body := strings.Repeat("v", 600)
	sum := sha256.Sum256([]byte(body))
	good := hex.EncodeToString(sum[:])
	stop := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }) //nolint:errcheck
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		// Longer than the stall limit in all, never silent for that long.
		for i := 0; i < 6; i++ {
			w.Write([]byte(body[:100])) //nolint:errcheck
			w.(http.Flusher).Flush()
			time.Sleep(60 * time.Millisecond)
		}
	})
	mux.HandleFunc("/short", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "600")
		w.Write([]byte(body[:300])) //nolint:errcheck
	})
	mux.HandleFunc("/large", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "5000")
		w.Write([]byte(body)) //nolint:errcheck
	})
	mux.HandleFunc("/endless", func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 4; i++ {
			w.Write([]byte(body)) //nolint:errcheck
			w.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/stalls", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body[:300])) //nolint:errcheck
		w.(http.Flusher).Flush()
		<-stop
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer close(stop)

	path := filepath.Join(t.TempDir(), "Vair.exe.new")
	get := func(from, sum string) error {
		return Download(srv.Client(), File{URL: srv.URL + from, SHA256: sum}, path, func(string, int) {})
	}
	for _, from := range []string{"/ok", "/slow"} {
		if err := get(from, strings.ToUpper(good)); err != nil {
			t.Fatalf("%s: %v", from, err)
		}
		if b, _ := os.ReadFile(path); string(b) != body {
			t.Fatalf("%s: %d bytes on the disk", from, len(b))
		}
		os.Remove(path)
	}
	for _, tc := range []struct{ from, sum string }{
		{"/ok", strings.Repeat("0", 64)}, {"/ok", ""}, {"/short", good}, {"/large", good},
		{"/endless", good}, {"/stalls", good}, {"/missing", good},
	} {
		err := get(tc.from, tc.sum)
		if err == nil {
			t.Errorf("%s: accepted", tc.from)
		}
		if tc.from == "/stalls" && !errors.Is(err, errStalled) {
			t.Errorf("a server that went silent: %v", err)
		}
		if _, err := os.Stat(path); err == nil {
			t.Errorf("%s: the file was left behind", tc.from)
			os.Remove(path)
		}
	}
}
