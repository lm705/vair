package zapret

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// tgz builds a gzip+tar archive from entries, in order. A nil body with a name
// ending in "/" is a directory; a non-empty link makes a symlink entry (to test
// that Unpack refuses one).
type entry struct {
	name string
	body []byte
	dir  bool
	link string
}

func tgz(entries []entry) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		switch {
		case e.dir:
			tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeDir, Mode: 0o700}) //nolint:errcheck
		case e.link != "":
			tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeSymlink, Linkname: e.link, Mode: 0o777}) //nolint:errcheck
		default:
			tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeReg, Size: int64(len(e.body)), Mode: 0o600}) //nolint:errcheck
			tw.Write(e.body)                                                                                        //nolint:errcheck
		}
	}
	tw.Close() //nolint:errcheck
	gz.Close() //nolint:errcheck
	return buf.Bytes()
}

// manifestFor builds a Manifest whose Files map matches the given regular files.
func manifestFor(files map[string][]byte) *Manifest {
	m := &Manifest{Version: "t", Files: map[string]string{}}
	for p, b := range files {
		m.Files[p] = sha(b)
	}
	return m
}

func TestUnpackGood(t *testing.T) {
	files := map[string][]byte{
		"presets/general.txt": []byte("--new\n--lua-desync=multisplit:pos=1\n"),
		"lua/zapret-lib.lua":  []byte("-- lib\n"),
		"lists/youtube.txt":   []byte("youtube.com\n"),
	}
	arch := tgz([]entry{
		{name: "presets/", dir: true},
		{name: "presets/general.txt", body: files["presets/general.txt"]},
		{name: "lua/zapret-lib.lua", body: files["lua/zapret-lib.lua"]},
		{name: "lists/youtube.txt", body: files["lists/youtube.txt"]},
	})
	dst := t.TempDir()
	if err := Unpack(arch, manifestFor(files), dst); err != nil {
		t.Fatalf("good bundle rejected: %v", err)
	}
	for p, want := range files {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(p)))
		if err != nil {
			t.Errorf("%q not written: %v", p, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%q content differs", p)
		}
	}
}

func TestUnpackRejects(t *testing.T) {
	good := map[string][]byte{"lua/x.lua": []byte("x")}

	t.Run("path traversal", func(t *testing.T) {
		arch := tgz([]entry{{name: "../escape.txt", body: []byte("x")}})
		if err := Unpack(arch, manifestFor(good), t.TempDir()); err == nil {
			t.Fatal("accepted a traversal entry")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		m := manifestFor(map[string][]byte{"lua/x.lua": []byte("x")})
		arch := tgz([]entry{{name: "lua/x.lua", link: "/etc/passwd"}})
		if err := Unpack(arch, m, t.TempDir()); err == nil {
			t.Fatal("accepted a symlink entry")
		}
	})
	t.Run("not in manifest", func(t *testing.T) {
		arch := tgz([]entry{{name: "lua/x.lua", body: []byte("x")}, {name: "lua/extra.lua", body: []byte("y")}})
		if err := Unpack(arch, manifestFor(good), t.TempDir()); err == nil {
			t.Fatal("accepted a file the manifest does not list")
		}
	})
	t.Run("wrong content", func(t *testing.T) {
		arch := tgz([]entry{{name: "lua/x.lua", body: []byte("TAMPERED")}})
		if err := Unpack(arch, manifestFor(good), t.TempDir()); err == nil {
			t.Fatal("accepted a file whose checksum does not match")
		}
	})
	t.Run("missing a listed file", func(t *testing.T) {
		m := manifestFor(map[string][]byte{"lua/x.lua": []byte("x"), "lists/needed.txt": []byte("needed")})
		arch := tgz([]entry{{name: "lua/x.lua", body: []byte("x")}}) // lists/needed.txt absent
		if err := Unpack(arch, m, t.TempDir()); err == nil {
			t.Fatal("accepted a bundle missing a listed file")
		}
	})
	t.Run("not gzip", func(t *testing.T) {
		if err := Unpack([]byte("not a gzip"), manifestFor(good), t.TempDir()); err == nil {
			t.Fatal("accepted non-gzip bytes")
		}
	})
	t.Run("duplicate entry", func(t *testing.T) {
		arch := tgz([]entry{{name: "lua/x.lua", body: []byte("x")}, {name: "lua/x.lua", body: []byte("x")}})
		if err := Unpack(arch, manifestFor(good), t.TempDir()); err == nil {
			t.Fatal("accepted a duplicate entry")
		}
	})
}
