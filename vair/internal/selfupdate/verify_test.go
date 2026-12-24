package selfupdate

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

// The point of these tests: the manifest decides what the program downloads and
// executes, so every way of failing to prove it must end at "no".

func testKey(t *testing.T) (pubB64 string, sign func([]byte) string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub),
		func(msg []byte) string {
			return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
		}
}

func TestManifestSignedByTheReleaseKeyIsAccepted(t *testing.T) {
	pub, sign := testKey(t)
	manifest := []byte(`{"version":"2.4.0","url":"https://…/Vair.exe","sha256":"deadbeef"}`)
	if err := verifyManifestWith(pub, manifest, sign(manifest)); err != nil {
		t.Fatalf("a manifest signed with the release key must verify: %v", err)
	}
	// Trailing whitespace is what a text editor and `echo` both add, and the
	// signing tool writes a newline of its own.
	if err := verifyManifestWith(pub, manifest, "  "+sign(manifest)+"\n"); err != nil {
		t.Errorf("surrounding whitespace must not matter: %v", err)
	}
}

func TestTamperedManifestIsRefused(t *testing.T) {
	pub, sign := testKey(t)
	manifest := []byte(`{"version":"2.4.0","url":"https://good/Vair.exe","sha256":"aaaa"}`)
	sig := sign(manifest)

	// The attack this exists to stop: a mirror serves its own URL and its own
	// matching hash, so the SHA-256 check downstream passes happily.
	swapped := []byte(`{"version":"2.4.0","url":"https://evil/Vair.exe","sha256":"bbbb"}`)
	if err := verifyManifestWith(pub, swapped, sig); err == nil {
		t.Fatal("a modified manifest must not verify")
	}
	// A single byte is enough.
	almost := append([]byte(nil), manifest...)
	almost[len(almost)-2] = 'b'
	if err := verifyManifestWith(pub, almost, sig); err == nil {
		t.Error("one changed byte must break the signature")
	}
}

func TestUnprovableManifestsAreRefused(t *testing.T) {
	pub, sign := testKey(t)
	manifest := []byte(`{"version":"2.4.0"}`)
	other, _ := testKey(t)

	for _, tc := range []struct {
		name string
		key  string
		sig  string
	}{
		{"no signature at all", pub, ""},
		{"not base64", pub, "!!!not base64!!!"},
		{"right length, wrong bytes", pub, base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))},
		{"signed by somebody else", other, sign(manifest)},
		// A build with no key compiled in must refuse everything rather than
		// accept everything — the failure has to be in the safe direction.
		{"build without a release key", "", sign(manifest)},
		{"key is not a key", "zzzz", sign(manifest)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyManifestWith(tc.key, manifest, tc.sig); err == nil {
				t.Fatal("this must not verify")
			}
		})
	}
}

// The key shipped in this build has to be usable, or every install silently
// stops updating — and nothing else in the test suite would notice.
func TestTheBuiltInReleaseKeyIsWellFormed(t *testing.T) {
	raw, err := base64.StdEncoding.DecodeString(releasePublicKey)
	if err != nil {
		t.Fatalf("releasePublicKey is not base64: %v", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		t.Fatalf("releasePublicKey is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
}
