package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"vair/helper/zapret"
	"vair/internal/selfupdate"
)

// check looks a manifest over before it is signed, and returns the check the
// program does on its signature: one for version.json, one for the DPI
// bundle's zapret.json, which only that one's archive hash tells apart.
func check(path string, raw []byte) (accept func(sig string) error, err error) {
	var kind struct {
		Archive *string `json:"archive_sha256"`
	}
	if err := json.Unmarshal(raw, &kind); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if kind.Archive != nil {
		return func(sig string) error { _, err := zapret.Verify(raw, sig); return err }, checkBundle(dir, raw)
	}
	return func(sig string) error { return selfupdate.VerifyManifest(raw, sig) }, checkUpdate(dir, raw)
}

// checkBundle: a manifest the service would take, and the archive it was made
// with, when that is beside it (bundle/out and bundle/embed have it under one
// name, the root of the repository under the other).
func checkBundle(dir string, raw []byte) error {
	var m zapret.Manifest
	if err := strictJSON(raw, &m); err != nil {
		return err
	}
	if err := m.Check(); err != nil {
		return err
	}
	for _, name := range []string{"bundle.tar.gz", "zapret.tar.gz"} {
		archive, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := m.VerifyArchive(archive); err != nil {
			return fmt.Errorf("%s beside it: %w", name, err)
		}
	}
	return nil
}

// kinds are the files every release has besides the portable exe: a copy
// installed from one of them finds its update under this name.
var kinds = []string{"windows/amd64/installer", "linux/amd64/deb", "linux/amd64/rpm", "linux/amd64/archlinux"}

var (
	versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// checkUpdate: every file of the release is there, under an address of that
// release, with a hash — the one of the file itself, where that lies beside the
// manifest, as in the release folder.
func checkUpdate(dir string, raw []byte) error {
	var m selfupdate.Manifest
	if err := strictJSON(raw, &m); err != nil {
		return err
	}
	if !versionRE.MatchString(m.Version) {
		return fmt.Errorf("version %q is not X.Y.Z", m.Version)
	}
	if strings.TrimSpace(m.Notes) == "" {
		return errors.New("it has no notes, which the update window shows")
	}
	files := map[string]selfupdate.File{"url": {URL: m.URL, SHA256: m.SHA256}}
	for _, k := range kinds {
		if _, ok := m.Assets[k]; !ok {
			return fmt.Errorf("it has no %s: copies installed from it would find no update", k)
		}
	}
	for k, f := range m.Assets {
		files[k] = f
	}
	base := "https://github.com/lm705/vair/releases/download/v" + m.Version + "/"
	seen := map[string]string{}
	for k, f := range files {
		name, ok := strings.CutPrefix(f.URL, base)
		if !ok || name == "" || strings.ContainsAny(name, "/\\?#%") {
			return fmt.Errorf("%s: %q is not a file of release v%s", k, f.URL, m.Version)
		}
		if !sha256RE.MatchString(f.SHA256) {
			return fmt.Errorf("%s: %q is not a SHA-256", k, f.SHA256)
		}
		if other := seen[f.SHA256]; other != "" {
			return fmt.Errorf("%s and %s have the same SHA-256", other, k)
		}
		seen[f.SHA256] = k
		data, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != f.SHA256 {
			return fmt.Errorf("%s: %s beside it has another SHA-256 than the manifest says", k, name)
		}
	}
	return nil
}

// strictJSON refuses a key the program does not read: a mistyped one would be
// a value it never sees.
func strictJSON(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(into)
}
