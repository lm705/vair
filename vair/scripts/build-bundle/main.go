package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// Usage, from dev/:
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
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "build-bundle:", err)
		os.Exit(1)
	}
	manifestBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "build-bundle:", err)
		os.Exit(1)
	}
	manifestBytes = append(manifestBytes, '\n')
	manifestPath := filepath.Join(*out, "zapret.json")
	archivePath := filepath.Join(*out, "bundle.tar.gz")
	if err := os.WriteFile(manifestPath, manifestBytes, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "build-bundle:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(archivePath, archive, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "build-bundle:", err)
		os.Exit(1)
	}
	fmt.Printf("bundle %s: %d preset(s), %d service(s), %d file(s)\n",
		m.Version, len(m.Presets), len(m.Services), len(m.Files))
	fmt.Printf("  %s (%d bytes)\n", archivePath, len(archive))
	fmt.Printf("  %s\n", manifestPath)
	fmt.Printf("  archive_sha256 %s\n", m.Archive)
	fmt.Printf("sign it:  go run ./scripts/sign-manifest -manifest %s -key <bundle key>\n", manifestPath)
}
