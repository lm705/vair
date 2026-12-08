package zapret

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Everything winws2 reads lives under one bundle directory the helper owns and
// the user cannot write. A path in a preset or manifest is therefore always
// bundle-relative, and the only safety question is whether, once cleaned, it
// stays inside the bundle. These helpers answer that lexically — which is sound
// precisely because the bundle is not user-writable, so there is no symlink a
// caller could plant to escape it (the same argument package validate makes for
// its allowed directories).
//
// Manifests and presets spell paths with forward slashes on every OS; the
// helper joins the result onto the bundle directory with the host's separator
// when it actually opens a file.

func reAll(expr string) *regexp.Regexp { return regexp.MustCompile(expr) }

// BundleRel validates a bundle-relative path and returns it cleaned, with
// forward slashes. It refuses anything that could point outside the bundle or
// name something other than a plain file: an empty path, an absolute one, a
// Windows drive or UNC path, a backslash (which Windows treats as a separator,
// so it must not sneak past a forward-slash check), a "." or ".." segment, a
// "~" (a short 8.3 name on Windows), a control character, or a trailing dot or
// space on a segment (which Windows drops).
func BundleRel(p string) (string, error) {
	bad := func(why string) (string, error) { return "", fmt.Errorf("path %q %s", p, why) }
	if p == "" {
		return bad("is empty")
	}
	if strings.ContainsRune(p, '\\') {
		return bad("has a backslash")
	}
	if strings.HasPrefix(p, "/") {
		return bad("is absolute")
	}
	// A Windows drive ("c:...") or a path that is just a drive-relative name.
	if len(p) >= 2 && p[1] == ':' {
		return bad("names a drive")
	}
	if strings.ContainsRune(p, '~') {
		return bad("uses a short (8.3) name")
	}
	if strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || strings.ContainsRune(`<>"|?*`, r) }) {
		return bad("has a character not allowed in a name")
	}
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "":
			return bad("has an empty segment")
		case seg == "." || seg == "..":
			return bad("has a relative segment")
		case strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " "):
			return bad("has a segment ending in a dot or a space")
		}
	}
	clean := path.Clean(p)
	// path.Clean cannot turn a path with no ".." segment into one that climbs
	// out, but a leading "/" or a residual ".." would show here — refuse both.
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return bad("escapes the bundle")
	}
	return clean, nil
}

// cleanSlash normalises a path to forward slashes and path.Clean form for use
// as a map key. It does not validate — callers that need validation use
// BundleRel.
func cleanSlash(p string) string {
	return path.Clean(strings.ReplaceAll(p, `\`, "/"))
}
