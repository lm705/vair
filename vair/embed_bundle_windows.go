//go:build windows

package main

import (
	_ "embed"

	"vair/internal/dpi"
)

// The DPI bundle that ships inside the Windows build (decision 9: zapret ships
// inside Vair). Both flavours carry it — the portable and the installed one —
// so the DPI engine works offline, out of the box: the app hands these bytes to
// the helper, which verifies the signature against BundlePublicKey before it
// unpacks anything, exactly as it does for a bundle fetched from the channel.
// The channel remains the source of updates.
//
// These are committed (unlike the engine binaries): a signed manifest, its
// signature and a small archive, ~1 KB in all. Rebuild them with
// `go run ./scripts/build-bundle` and re-sign, then copy bundle/out/* here.
var (
	//go:embed bundle/embed/zapret.json
	embeddedDPIManifest []byte
	//go:embed bundle/embed/zapret.json.sig
	embeddedDPISig []byte
	//go:embed bundle/embed/bundle.tar.gz
	embeddedDPIArchive []byte
)

func init() {
	dpi.SetEmbeddedBundle(embeddedDPIManifest, embeddedDPISig, embeddedDPIArchive)
}
