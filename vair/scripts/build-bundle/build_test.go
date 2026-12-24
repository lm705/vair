package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vair/helper/zapret"
)

// TestBuildAndVerify builds the committed bundle source and takes it through
// the same path the privileged helper does — sign, verify the signature over
// the manifest's exact bytes, then unpack. A throwaway key stands in for the
// bundle key, so this checks the pipeline, not a particular key. Build itself
// already unpacks as a self-check; this adds the signature round-trip the
// helper's Verify performs, including the manifest's own sanity gate.
func TestBuildAndVerify(t *testing.T) {
	m, _, err := Build("../../bundle/src", "")
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	manifestBytes, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestBytes))

	got, err := zapret.VerifyWith(base64.StdEncoding.EncodeToString(pub), manifestBytes, sig)
	if err != nil {
		t.Fatalf("VerifyWith: %v", err)
	}
	if got.Version != m.Version {
		t.Errorf("version: got %q, want %q", got.Version, m.Version)
	}
	if len(got.Presets) == 0 {
		t.Fatal("manifest defines no presets")
	}
	if _, ok := got.Preset("general"); !ok {
		t.Errorf("preset %q missing from the built bundle", "general")
	}
	// The VPN servers' strategies, with Auto first (what an unset choice gets)
	// and the notices they ship under.
	if len(got.VPN) == 0 || got.VPN[0].ID != "auto" {
		t.Errorf("VPN strategies %+v, want Auto first", got.VPN)
	}
	for _, f := range []string{"licenses/igareck.txt", "licenses/GPL-3.0.txt"} {
		if _, ok := got.Files[f]; !ok {
			t.Errorf("the bundle lacks %s", f)
		}
	}

	// A single flipped byte in the manifest must fail the signature.
	bad := append([]byte(nil), manifestBytes...)
	bad[len(bad)/2] ^= 0x01
	if _, err := zapret.VerifyWith(base64.StdEncoding.EncodeToString(pub), bad, sig); err == nil {
		t.Error("a tampered manifest verified, want failure")
	}
}

// A source that would make a bundle the service refuses, or one that does more
// than it says, is refused before there is anything to sign.
func TestBuildRefuses(t *testing.T) {
	edit := func(file, old, new string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			p := filepath.Join(dir, filepath.FromSlash(file))
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			text := new
			if old != "" {
				if !strings.Contains(string(raw), old) {
					t.Fatalf("%s has no %q", file, old)
				}
				text = strings.Replace(string(raw), old, new, 1)
			}
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, change := range map[string]func(*testing.T, string){
		"an empty host list":          edit("lists/youtube.txt", "", "# nothing\n"),
		"a wildcard the engine lacks": edit("lists/youtube.txt", "", "*.example.com\n"),
		"an address among the names":  edit("lists/youtube.txt", "", "example.com\nhttps://example.com/\n"),
		"a mistyped key":              edit("bundle.json", `"group":`, `"grup":`),
		"a bad min_vair":              edit("bundle.json", `"min_vair": "`, `"min_vair": "v`),
		"a bad id":                    edit("bundle.json", `"id": "auto"`, `"id": "Auto!"`),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS("../../bundle/src")); err != nil {
				t.Fatal(err)
			}
			change(t, dir)
			if _, _, err := Build(dir, ""); err == nil {
				t.Error("built without an error")
			} else {
				t.Log(err)
			}
		})
	}
}

// The signature beside a manifest that changed is not this manifest's.
func TestWriteOutDropsAnOldSignature(t *testing.T) {
	dir := t.TempDir()
	man, arch := filepath.Join(dir, "zapret.json"), filepath.Join(dir, "bundle.tar.gz")
	m := &zapret.Manifest{Version: "1"}
	if unsigned, err := writeOut(m, []byte("a"), man, arch); err != nil || !unsigned {
		t.Fatalf("a new manifest: unsigned %v, %v", unsigned, err)
	}
	if err := os.WriteFile(man+".sig", []byte("sig"), 0o644); err != nil {
		t.Fatal(err)
	}
	if unsigned, err := writeOut(m, []byte("a"), man, arch); err != nil || unsigned {
		t.Fatalf("the same manifest again: unsigned %v, %v", unsigned, err)
	}
	m.Version = "2"
	if unsigned, err := writeOut(m, []byte("b"), man, arch); err != nil || !unsigned {
		t.Fatalf("a changed manifest: unsigned %v, %v", unsigned, err)
	}
	if _, err := os.Stat(man + ".sig"); err == nil {
		t.Error("the old signature is still there")
	}
}
