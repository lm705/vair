package engines

import (
	"os"
	"path/filepath"
	"testing"
)

// An engine changed past its first bytes is not the one this build carries.
func TestNeedsExtractReadsTheWholeFile(t *testing.T) {
	src := make([]byte, 4096)
	for i := range src {
		src[i] = byte(i)
	}
	dst := filepath.Join(t.TempDir(), "sing-box.exe")
	if err := os.WriteFile(dst, src, 0o600); err != nil {
		t.Fatal(err)
	}
	if needsExtract(dst, src) {
		t.Fatal("the same file would be written again")
	}
	changed := append([]byte(nil), src...)
	changed[3000] ^= 0xff
	if err := os.WriteFile(dst, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if !needsExtract(dst, src) {
		t.Fatal("a file changed at byte 3000 passed for the engine")
	}
}
