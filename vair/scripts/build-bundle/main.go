package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"vair/helper/zapret"
)

// Usage, from vair/:
//
//	go run ./scripts/build-bundle                 # reads bundle/src, writes bundle/out
//	go run ./scripts/build-bundle -archive-url https://…/zapret-bundle.tar.gz
//
// Then sign the manifest with the bundle key (NOT the release key):
//
//	go run ./scripts/sign-manifest -manifest bundle/out/zapret.json -key <bundle key>
//
// which writes bundle/out/zapret.json.sig beside it. Publish or embed both the
// manifest and the archive together; the helper checks the signature over the
// manifest's exact bytes before it trusts a word of it.
func main() {
	src := flag.String("src", "bundle/src", "bundle source directory (a bundle.json and the files it names)")
	out := flag.String("out", "bundle/out", "where to write zapret.json and bundle.tar.gz")
	archiveURL := flag.String("archive-url", "", "https URL the app fetches the archive from (empty for an embedded bundle)")
	flag.Parse()

	m, archive, err := Build(*src, *archiveURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "build-bundle:", err)
		os.Exit(1)
	}
	manifestPath := filepath.Join(*out, "zapret.json")
	archivePath := filepath.Join(*out, "bundle.tar.gz")
	unsigned, err := writeOut(m, archive, manifestPath, archivePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "build-bundle:", err)
		os.Exit(1)
	}
	fmt.Printf("bundle %s: %d preset(s), %d service(s), %d file(s)\n",
		m.Version, len(m.Presets), len(m.Services), len(m.Files))
	fmt.Printf("  %s (%d bytes)\n", archivePath, len(archive))
	fmt.Printf("  %s\n", manifestPath)
	fmt.Printf("  archive_sha256 %s\n", m.Archive)
	if !unsigned {
		fmt.Println("the manifest is the one already signed there")
		return
	}
	fmt.Printf("sign it:  go run ./scripts/sign-manifest -manifest %s -key <bundle key>\n", manifestPath)
}

// writeOut writes the two files, and says whether the manifest has to be signed.
// The signature beside a manifest that changed is another manifest's, and goes:
// left there, it looks like a signed bundle that every service refuses.
func writeOut(m *zapret.Manifest, archive []byte, manifestPath, archivePath string) (unsigned bool, err error) {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return false, err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o755); err != nil {
		return false, err
	}
	sig := manifestPath + ".sig"
	if old, err := os.ReadFile(manifestPath); err != nil || !bytes.Equal(old, raw) {
		if err := os.Remove(sig); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	if err := os.WriteFile(manifestPath, raw, 0o644); err != nil {
		return false, err
	}
	if err := os.WriteFile(archivePath, archive, 0o644); err != nil {
		return false, err
	}
	_, err = os.Stat(sig)
	return err != nil, nil
}
