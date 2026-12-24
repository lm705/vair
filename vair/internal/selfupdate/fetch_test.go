package selfupdate

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// End to end over real HTTP, because the interesting failures live in the
// plumbing: which URL the signature is fetched from, what happens when it is
// missing, and whether anything from an unproven manifest reaches the caller.
func TestFetchUpdateManifestRefusesWhatItCannotProve(t *testing.T) {
	manifest := `{"version":"9.9.9","url":"https://example.org/Vair.exe","sha256":"aa"}`

	newServer := func(sig string, serveSig bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				if !serveSig {
					http.NotFound(w, r)
					return
				}
				w.Write([]byte(sig)) //nolint:errcheck
				return
			}
			w.Write([]byte(manifest)) //nolint:errcheck
		}))
	}

	// The real key of this build cannot sign, so the honest path is exercised
	// by pointing the verifier at a key we hold — see verifyManifestWith. Here
	// we only need the refusals, which do not depend on which key is built in.
	for _, tc := range []struct {
		name     string
		sig      string
		serveSig bool
	}{
		{"signature file missing", "", false},
		{"signature is empty", "", true},
		{"signature is garbage", "not-a-signature", true},
		{"signature is for another manifest", "MEUCIQD…", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(tc.sig, tc.serveSig)
			defer srv.Close()
			m, err := fetchFrom(srv.Client(), srv.URL+"/version.json")
			if err == nil {
				t.Fatalf("an unverified manifest must not be returned, got %+v", m)
			}
			if m != nil {
				t.Error("no part of an unverified manifest may reach the caller")
			}
		})
	}
}

// The signature is fetched from the manifest URL plus ".sig" — the client and
// the signing tool have to agree on that, and nothing else enforces it.
func TestSignatureIsFetchedNextToTheManifest(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		if strings.HasSuffix(r.URL.Path, ".sig") {
			http.NotFound(w, r) // the fetch fails; the path it asked for is the point
			return
		}
		w.Write([]byte(`{"version":"9.9.9"}`)) //nolint:errcheck
	}))
	defer srv.Close()

	fetchFrom(srv.Client(), srv.URL+"/version.json") //nolint:errcheck
	if len(asked) < 2 || asked[0] != "/version.json" || asked[1] != "/version.json.sig" {
		t.Fatalf("expected /version.json then /version.json.sig, got %v", asked)
	}
}

// What the signing tool writes must be what this build accepts. The tool signs
// the file's raw bytes; if either side ever starts re-serialising the JSON,
// this fails and the release is saved from shipping a manifest nobody can
// verify.
func TestPublishedManifestVerifiesAgainstTheBuiltInKey(t *testing.T) {
	raw, err := os.ReadFile("../../../version.json")
	if err != nil {
		t.Skip("no published manifest in this tree")
	}
	sig, err := os.ReadFile("../../../version.json.sig")
	if err != nil {
		t.Fatal("version.json has no signature beside it — publishing it would stop updates for every client")
	}
	if err := VerifyManifest(raw, string(sig)); err != nil {
		t.Fatalf("the published manifest does not verify against the key in this build: %v", err)
	}
}
