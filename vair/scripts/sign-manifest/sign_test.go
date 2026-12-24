package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// folder makes a folder with a manifest and a throwaway key.
func folder(t *testing.T, name string, raw []byte) (manifest, key string) {
	t.Helper()
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest, key = filepath.Join(dir, name), filepath.Join(dir, "test.key")
	if err := os.WriteFile(manifest, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte(base64.StdEncoding.EncodeToString(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	return manifest, key
}

func published(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A signature by a key the program does not have is not written, so there is
// none to publish. With -any-key it is.
func TestSignRefusesAKeyTheProgramDoesNotHave(t *testing.T) {
	for name, src := range map[string]string{"version.json": "../version.json", "zapret.json": "bundle/embed/zapret.json"} {
		t.Run(name, func(t *testing.T) {
			man, key := folder(t, name, published(t, src))
			if err := os.WriteFile(man+".sig", []byte("the one before"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := sign(man, key, false); err == nil || !strings.Contains(err.Error(), "does not accept") {
				t.Fatalf("a foreign key: %v", err)
			}
			if got, _ := os.ReadFile(man + ".sig"); string(got) != "the one before" {
				t.Error("the signature that was there is gone")
			}
			if err := sign(man, key, true); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(man + ".sig"); len(got) < 80 {
				t.Errorf("-any-key wrote %q", got)
			}
		})
	}
}

// The signatures published with the two manifests are ones this tool would have
// let through.
func TestPublishedManifestsPass(t *testing.T) {
	for _, src := range []string{"../version.json", "bundle/embed/zapret.json"} {
		raw := published(t, src)
		accept, err := check(filepath.Join("..", "..", filepath.FromSlash(src)), raw)
		if err != nil {
			t.Errorf("%s: %v", src, err)
			continue
		}
		if err := accept(string(published(t, src+".sig"))); err != nil {
			t.Errorf("%s: %v", src, err)
		}
	}
}

func TestCheckRefusesAManifestNobodyCouldUse(t *testing.T) {
	good := string(published(t, "../version.json"))
	_, rest, _ := strings.Cut(good, `"version": "`)
	version, _, _ := strings.Cut(rest, `"`)
	for name, c := range map[string]struct{ old, new string }{
		"not JSON":              {"{", "{{"},
		"a mistyped key":        {`"notes":`, `"note":`},
		"the version before":    {`"version": "` + version, `"version": "0.0.1`},
		"a v in the version":    {`"version": "`, `"version": "v`},
		"another site":          {"https://github.com/lm705/", "https://example.com/lm705/"},
		"no encryption":         {"https://github.com/", "http://github.com/"},
		"a cut-off hash":        {`"sha256": "`, `"sha256": "00`},
		"an installed kind out": {`"linux/amd64/rpm"`, `"linux/amd64/rmp"`},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(good, c.old) {
				t.Fatalf("version.json has no %q", c.old)
			}
			man, key := folder(t, "version.json", []byte(strings.Replace(good, c.old, c.new, 1)))
			err := sign(man, key, true)
			if err == nil {
				t.Fatal("signed")
			}
			t.Log(err)
			if _, err := os.Stat(man + ".sig"); err == nil {
				t.Error("a signature was written")
			}
		})
	}

	// The files of the release beside the manifest have to be the ones it names.
	man, key := folder(t, "version.json", []byte(good))
	exe := filepath.Join(filepath.Dir(man), "Vair.exe")
	if err := os.WriteFile(exe, []byte("another build"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := sign(man, key, true); err == nil {
		t.Error("signed over a file with another hash")
	}
	sum := sha256.Sum256([]byte("another build"))
	_, rest, _ = strings.Cut(good, `"sha256": "`)
	fixed := strings.Replace(good, rest[:64], hex.EncodeToString(sum[:]), 1)
	if err := os.WriteFile(man, []byte(fixed), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := sign(man, key, true); err != nil {
		t.Errorf("the right file beside it: %v", err)
	}
}
