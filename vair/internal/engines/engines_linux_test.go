package engines

import (
	"os"
	"path/filepath"
	"testing"
)

// An engine behind a symbolic link goes by the name the system reports for it
// once it runs, the target's.
func TestRealPathFollowsLinks(t *testing.T) {
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(top, "real", "sing-box")
	if err := os.Mkdir(filepath.Dir(want), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(want, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(want), filepath.Join(top, "link")); err != nil {
		t.Fatal(err)
	}
	if got := realPath(filepath.Join(top, "link", "sing-box")); got != want {
		t.Errorf("%s, want %s", got, want)
	}
	if gone := filepath.Join(top, "nowhere", "xray"); realPath(gone) != gone {
		t.Errorf("a missing file became %s", realPath(gone))
	}
}
