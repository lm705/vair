package bundlespec

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"vair/helper/zapret"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A key bundle.json has and this package does not would be lost on writing, and
// a mistyped one would be a setting that silently does nothing — inside an
// entry as much as at the top.
func TestReadRefusesUnknownKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bundle.json")
	for _, text := range []string{
		`{"version":"1","lua_compat":6,"presets":[],"servises":[]}`,
		`{"version":"1","lua_compat":6,"presets":[{"id":"a","name":{},"file":"presets/a.txt","grup":"x"}]}`,
		`{"version":"1","lua_compat":6,"presets":[],"services":[{"id":"a","name":{},"file":"lists/a.txt","defualt":true}]}`,
		`{"version":"1","lua_compat":6,"presets":[]} {}`,
	} {
		write(t, p, text)
		if _, err := Read(p); err == nil {
			t.Errorf("read without an error: %s", text)
		}
	}
	if _, err := Read(filepath.Join("..", "..", "..", "bundle", "src", "bundle.json")); err != nil {
		t.Errorf("the project's own bundle.json: %v", err)
	}
}

func TestOutputTouchesNothingUntilWritten(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "presets", "x", "old.txt")
	write(t, old, "old")
	write(t, filepath.Join(dir, "presets", "general.txt"), "general")

	o := NewOutput(dir, "presets/x")
	if err := o.Add("presets/x/new.txt", []byte("new")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../out.txt", "/etc/x", "presets/../../x", `presets\x`, "C:x"} {
		if err := o.Add(bad, nil); err == nil {
			t.Errorf("a file named %q was taken", bad)
		}
	}
	if err := o.Add("presets/x/new.txt", []byte("another")); err == nil {
		t.Error("two different files took one name")
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatal("a file went before anything was written")
	}
	if err := o.Write(&Spec{Version: "1", LuaCompat: 6}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("the tool's own folder kept a file of the run before")
	}
	for _, f := range []string{"presets/x/new.txt", "presets/general.txt", "bundle.json"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(f))); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestReadFakeStaysInItsFolder(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "bin")
	write(t, filepath.Join(dir, "tls.bin"), "\x16\x03")
	write(t, filepath.Join(dir, "empty.bin"), "")
	write(t, filepath.Join(root, "secret.bin"), "secret")
	if _, err := ReadFake(dir, "tls.bin"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"../secret.bin", `..\secret.bin`, "x/../../secret.bin", "C:secret.bin", ".bin", "tls.txt", "", "empty.bin", "absent.bin"} {
		if _, err := ReadFake(dir, bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestReplacePresetsKeepsThePlace(t *testing.T) {
	list := func(ids ...string) (out []zapret.Preset) {
		for _, id := range ids {
			out = append(out, zapret.Preset{ID: id})
		}
		return out
	}
	for _, c := range []struct{ have, with, want []zapret.Preset }{
		{list("a", "x-1", "x-2", "b"), list("x-2", "x-3"), list("a", "x-2", "x-3", "b")},
		{list("a", "x-1", "b", "x-2"), list("x-3"), list("a", "x-3", "b")},
		{list("a", "b"), list("x-1"), list("a", "b", "x-1")},
	} {
		if got := ReplacePresets(c.have, "x-", c.with); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v with %v: got %v, want %v", c.have, c.with, got, c.want)
		}
	}
}
