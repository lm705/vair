// Package selfupdate updates the program itself: the signed manifest of the
// latest build (version.json), the download it names, checked against its
// SHA-256, and the swap of the running exe on Windows.
//
// When to look, and what the window shows, is core's (core/update.go).
package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Logf receives the few lines the updater has to say; core sets it.
var Logf = func(level, format string, args ...interface{}) {}

// updateManifestURLs point at a small JSON describing the latest build. Same
// raw + githack fallback pattern as the config sources.
var manifestURLs = []string{
	"https://raw.githubusercontent.com/lm705/vair/main/version.json",
	"https://raw.githack.com/lm705/vair/main/version.json",
}

// Manifest is the published version.json.
//
// url/sha256 describe the Windows build and are the ORIGINAL fields: every
// released client reads them, so they can never change meaning or disappear.
// Assets carries everything else, keyed "<goos>/<goarch>[/<kind>]":
//
//	{
//	  "version": "2.3.0",
//	  "url":     "…/Vair.exe",          // windows/amd64, kept for old clients
//	  "sha256":  "…",
//	  "assets": {
//	    "linux/amd64/deb": {"url": "…/vair_2.3.0-1_amd64.deb", "sha256": "…"},
//	    "linux/amd64/rpm": {"url": "…/vair-2.3.0-1.x86_64.rpm", "sha256": "…"}
//	  }
//	}
//
// A manifest without Assets behaves exactly as before, which is why this can
// ship before anything publishes one.
type Manifest struct {
	Version string          `json:"version"`
	URL     string          `json:"url"`
	SHA256  string          `json:"sha256"`
	Notes   string          `json:"notes,omitempty"`
	Assets  map[string]File `json:"assets,omitempty"`
}

type File struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// FileFor returns the download for THIS build, and whether one was found.
//
// The kind comes from how the app was installed (Capabilities.SelfUpdate), so a
// packaged copy is pointed at the .deb and never at a tarball it could not use.
// Falls back to the top-level url/sha256, which is the Windows build — correct
// on Windows, and on Linux it means "no asset for you", which the caller turns
// into a link rather than a download.
// kind is taken as an argument rather than read inside, so the selection can be
// tested for an install kind this machine does not have — the packaged-Linux
// case is unreachable from a test binary, which never lives in a system prefix.
func (m *Manifest) FileFor(kind string) (File, bool) {
	base := runtime.GOOS + "/" + runtime.GOARCH
	if kind != "" && kind != "none" && kind != "inplace" {
		if a, ok := m.Assets[base+"/"+kind]; ok && a.URL != "" {
			return a, true
		}
	}
	// A copy the setup program installed is updated by the setup program.
	// Without one in the manifest there is nothing to offer: the plain entry and
	// the top-level url are the portable exe, which its Download button used to
	// hand out under a note promising the setup program.
	if kind == "installer" {
		return File{}, false
	}
	if a, ok := m.Assets[base]; ok && a.URL != "" {
		return a, true
	}
	if runtime.GOOS == "windows" && m.URL != "" {
		return File{URL: m.URL, SHA256: m.SHA256}, true
	}
	return File{}, false
}

// parseSemver turns "v1.9.0" / "1.9" into comparable parts; missing parts are 0.
func parseSemver(s string) [3]int {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "v"))
	var out [3]int
	for i, p := range strings.SplitN(s, ".", 3) {
		num := p
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				num = p[:j]
				break
			}
		}
		n, _ := strconv.Atoi(num)
		out[i] = n
	}
	return out
}

// Newer reports whether a is a strictly newer version than b.
func Newer(a, b string) bool {
	pa, pb := parseSemver(a), parseSemver(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

// Fetch asks each address in turn for a manifest that can be proven.
func Fetch(client *http.Client) (*Manifest, error) {
	err := errors.New("could not reach the update server")
	for _, u := range manifestURLs {
		var m *Manifest
		if m, err = fetchFrom(client, u); err == nil {
			return m, nil
		}
	}
	return nil, err
}

// fetchUpdateManifest pulls version.json from one URL, checks its signature,
// and decodes it.
//
// Order matters: nothing from the document is used before the signature holds.
// The manifest names the download URL and the hash it must match, so an
// unverified one decides what this program executes.
func fetchFrom(client *http.Client, u string) (*Manifest, error) {
	raw, err := FetchBounded(client, u, 64*1024)
	if err != nil {
		return nil, err
	}
	sig, err := FetchBounded(client, u+".sig", 1024)
	if err != nil {
		// No signature reachable is the same outcome as a bad one: unproven.
		return nil, ErrUnverified
	}
	if err := verifyManifest(raw, string(sig)); err != nil {
		Logf("warn", "update: signature check failed for %s", u)
		return nil, err
	}

	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if m.Version == "" {
		return nil, fmt.Errorf("manifest has no version")
	}
	return &m, nil
}

// FetchBounded reads at most max bytes from u.
func FetchBounded(client *http.Client, u string, max int64) ([]byte, error) {
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
}

// maxDownload is more than any build of the program: past it the file is not
// ours, and the disk is not filled to find that out from the checksum.
var maxDownload int64 = 1 << 30

// stallLimit ends a download nothing has arrived for. The time the whole of it
// takes is the connection's: 160 MB through a slow server used to run into a
// limit of 20 minutes.
var stallLimit = time.Minute

var errStalled = errors.New("the server stopped sending")

// Download fetches a into path and checks it against its SHA-256, telling
// progress about "downloading" with its percent and "verifying". A file that
// cannot be trusted is not left behind.
func Download(client *http.Client, a File, path string, progress func(stage string, pct int)) (err error) {
	progress("downloading", 0)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	stall := time.AfterFunc(stallLimit, func() { cancel(errStalled) })
	defer stall.Stop()
	why := func(err error) error {
		if errors.Is(context.Cause(ctx), errStalled) {
			return errStalled
		}
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download failed: %w", why(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download HTTP %d", resp.StatusCode)
	}
	total := resp.ContentLength
	if total > maxDownload {
		return fmt.Errorf("download is %d MB — too large to be an update", total>>20)
	}
	out, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			out.Close()
			os.Remove(path)
		}
	}()
	h := sha256.New()
	buf := make([]byte, 256*1024)
	var done int64
	lastPct := -1
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			stall.Reset(stallLimit)
			if done += int64(n); done > maxDownload {
				return errors.New("download is too large to be an update")
			}
			if _, werr := out.Write(buf[:n]); werr != nil {
				return fmt.Errorf("write: %w", werr)
			}
			h.Write(buf[:n])
			if total > 0 {
				if pct := int(done * 100 / total); pct != lastPct {
					lastPct = pct
					progress("downloading", pct)
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fmt.Errorf("download: %w", why(rerr))
		}
	}
	// On a full disk the last of it can fail only here.
	if err := out.Close(); err != nil {
		return fmt.Errorf("write: %w", err)
	}

	progress("verifying", 100)
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), a.SHA256) {
		return errors.New("checksum mismatch — download rejected")
	}
	return nil
}
