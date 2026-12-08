package zapret

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Unpacking the bundle archive. The archive arrives over the pipe, already
// matched against the manifest's archive SHA-256 by the caller, and is unpacked
// into a directory the service owns. Even so the archive is treated as hostile
// input: a tar can name paths that climb out of the directory, carry symlinks
// and devices, or decompress to far more than its size. So this admits only
// regular files and directories, only at manifest-listed, in-bundle paths, each
// matched against its own SHA-256 as it is written, under a total-size budget.
//
// What it does not do is choose where to put the result or when to switch to
// it: the service unpacks into a fresh directory and swaps its "current"
// pointer only once this has returned without error, so a bundle that fails to
// unpack — or, later, fails to run — never replaces the one in use.

// maxUnpacked bounds the decompressed total, so a small archive cannot expand
// into the disk (or, on Windows, ProgramData). The presets, Lua and lists
// together are a few megabytes; this is generous headroom, not a target.
const maxUnpacked = 64 << 20

// Unpack extracts archive into destDir, verifying every file against m. destDir
// is created if absent. It returns an error naming the first problem and leaves
// a partial directory behind — the caller discards a staging directory that did
// not unpack cleanly rather than trusting it.
func Unpack(archive []byte, m *Manifest, destDir string) error {
	// The bundle is read-only program data — signed, verified, not secret — and
	// on Linux the engine reads it after dropping to an unprivileged uid (nfqws2
	// --uid), so the tree is world-readable and world-traversable: 0755 dirs,
	// 0644 files. On Windows the inherited ACLs govern and the mode bits are
	// cosmetic, so the same values are harmless there.
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("bundle is not a gzip archive: %w", err)
	}
	defer gz.Close() //nolint:errcheck

	tr := tar.NewReader(gz)
	budget := int64(maxUnpacked)
	seen := make(map[string]bool, len(m.Files))

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("bundle archive is malformed: %w", err)
		}
		switch hdr.Typeflag {
		case tar.TypeXGlobalHeader, tar.TypeXHeader:
			continue // pax metadata, not a file
		case tar.TypeDir:
			// A tar directory name ends in "/" by convention; trim it so the
			// path check does not read it as an empty final segment.
			rel, err := BundleRel(strings.TrimRight(hdr.Name, "/"))
			if err != nil {
				return fmt.Errorf("archive entry %q: %w", hdr.Name, err)
			}
			if err := os.MkdirAll(filepath.Join(destDir, filepath.FromSlash(rel)), 0o755); err != nil {
				return err
			}
			continue
		case tar.TypeReg:
			// handled below
		default:
			// A symlink, hardlink, device or fifo has no business in a bundle and
			// is exactly how a tar escapes its directory.
			return fmt.Errorf("archive entry %q is not a regular file", hdr.Name)
		}

		rel, err := BundleRel(hdr.Name)
		if err != nil {
			return fmt.Errorf("archive entry %q: %w", hdr.Name, err)
		}
		if _, ok := m.Files[rel]; !ok {
			return fmt.Errorf("%w: archive carries %q, which the manifest does not list", ErrUnverified, rel)
		}
		if seen[rel] {
			return fmt.Errorf("archive lists %q twice", rel)
		}

		// Read under the shared budget: LimitReader one past what is left tells
		// an over-budget file from one that just fits.
		data, err := io.ReadAll(io.LimitReader(tr, budget+1))
		if err != nil {
			return fmt.Errorf("read %q from the archive: %w", rel, err)
		}
		if int64(len(data)) > budget {
			return fmt.Errorf("bundle unpacks to more than %d bytes", maxUnpacked)
		}
		budget -= int64(len(data))

		if err := m.VerifyFile(rel, data); err != nil {
			return err
		}
		dst := filepath.Join(destDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return fmt.Errorf("write %q: %w", rel, err)
		}
		seen[rel] = true
	}

	// Every file the manifest promises must be here: a preset or list missing
	// now is a start that fails obscurely later.
	var missing []string
	for p := range m.Files {
		if !seen[p] {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: the archive is missing %d file(s) the manifest lists, e.g. %q", ErrUnverified, len(missing), missing[0])
	}
	return nil
}
