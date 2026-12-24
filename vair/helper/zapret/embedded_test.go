package zapret

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCommittedEmbeddedBundleVerifies takes the bundle that is compiled into
// Vair (bundle/embed, via go:embed) through the same gates the helper applies
// before it runs anything from it: the signature over the manifest's exact
// bytes against the built-in key, the archive's checksum, and the unpack with
// its per-file checksums.
//
// Nothing else checks the committed bytes against the key in this build, and
// two ordinary mistakes break them without touching any code: rebuilding the
// bundle and forgetting to re-sign or copy one of the three files, and a
// checkout that rewrites zapret.json's line endings (core.autocrlf) — the
// signature is over the bytes, so a CRLF copy no longer verifies and a build
// made from it ships a bundle the helper refuses. .gitattributes pins the
// bytes; this is what says so when the pin is lost.
func TestCommittedEmbeddedBundleVerifies(t *testing.T) {
	dir := filepath.Join("..", "..", "bundle", "embed")
	manifest, err := os.ReadFile(filepath.Join(dir, "zapret.json"))
	if err != nil {
		t.Skipf("no embedded bundle in this tree: %v", err)
	}
	sig, err := os.ReadFile(filepath.Join(dir, "zapret.json.sig"))
	if err != nil {
		t.Fatalf("the embedded manifest has no signature beside it: %v", err)
	}
	archive, err := os.ReadFile(filepath.Join(dir, "bundle.tar.gz"))
	if err != nil {
		t.Fatalf("the embedded manifest has no archive beside it: %v", err)
	}

	m, err := Verify(manifest, string(sig))
	if err != nil {
		t.Fatalf("the embedded manifest does not verify against the key in this build "+
			"(re-signed? line endings rewritten by the checkout?): %v", err)
	}
	if err := m.VerifyArchive(archive); err != nil {
		t.Fatalf("the embedded archive is not the one the manifest names: %v", err)
	}
	if err := Unpack(archive, m, filepath.Join(t.TempDir(), "bundle")); err != nil {
		t.Fatalf("the embedded archive does not unpack cleanly: %v", err)
	}
	// Every preset must pass the gate the helper runs it through at start.
	for _, p := range m.Presets {
		if _, ok := m.Files[cleanSlash(p.File)]; !ok {
			t.Errorf("preset %q names %q, which the manifest does not list", p.ID, p.File)
		}
	}
}
