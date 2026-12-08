package api

import "strings"

// CompareBundleVersions orders two DPI-bundle versions: negative when a is
// older than b, zero when they are the same, positive when a is newer.
//
// A version is a date, "2026.11.09", optionally followed by a pre-release tag,
// "2026.11.09-dev5". The date decides first. On the same date the plain version
// is the newer one — it is the release the "-dev" builds led up to — and two
// tagged versions compare by the number their tag ends in, then by the tag.
//
// They used to be compared as plain strings, which got exactly these cases
// wrong: "-dev10" sorted before "-dev5", and the release of a day sorted before
// every development build of the same day, so a machine that had tried one never
// took the release. An empty version is older than any other.
func CompareBundleVersions(a, b string) int {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == b {
		return 0
	}
	if a == "" {
		return -1
	}
	if b == "" {
		return 1
	}
	da, ta, _ := strings.Cut(a, "-")
	db, tb, _ := strings.Cut(b, "-")
	if da != db {
		// Dates are fixed-width and zero-padded, so the string order is the date
		// order; a malformed one still gets a stable answer.
		if da < db {
			return -1
		}
		return 1
	}
	switch {
	case ta == "" && tb != "":
		return 1
	case ta != "" && tb == "":
		return -1
	}
	na, pa := tagNumber(ta)
	nb, pb := tagNumber(tb)
	if pa == pb && na != nb {
		if na < nb {
			return -1
		}
		return 1
	}
	return strings.Compare(ta, tb)
}

// tagNumber splits "dev12" into 12 and "dev". A tag with no trailing number
// counts as number 0.
func tagNumber(tag string) (n int, prefix string) {
	i := len(tag)
	for i > 0 && tag[i-1] >= '0' && tag[i-1] <= '9' {
		i--
	}
	for _, c := range tag[i:] {
		n = n*10 + int(c-'0')
		if n > 1<<30 {
			break
		}
	}
	return n, tag[:i]
}
