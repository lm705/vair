package api

import "testing"

func TestCompareBundleVersions(t *testing.T) {
	// Each row: a is older than b.
	older := [][2]string{
		{"", "2026.11.09"},
		{"2026.11.08", "2026.11.09"},
		{"2026.11.09-dev5", "2026.11.10-dev1"},
		// The two cases a plain string comparison got wrong.
		{"2026.11.09-dev5", "2026.11.09-dev10"},
		{"2026.11.09-dev5", "2026.11.09"},
		{"2026.11.09-dev10", "2026.11.09"},
		{"2026.11.09-beta2", "2026.11.09-dev1"}, // different tags: by the tag
		{"2026.11.09-dev", "2026.11.09-dev1"},
		{"2026.10.31", "2026.11.01-dev1"},
	}
	for _, c := range older {
		if got := CompareBundleVersions(c[0], c[1]); got >= 0 {
			t.Errorf("%q vs %q = %d, want older", c[0], c[1], got)
		}
		if got := CompareBundleVersions(c[1], c[0]); got <= 0 {
			t.Errorf("%q vs %q = %d, want newer", c[1], c[0], got)
		}
	}
	for _, v := range []string{"", "2026.11.09", "2026.11.09-dev5", " 2026.11.09 "} {
		if got := CompareBundleVersions(v, v); got != 0 {
			t.Errorf("%q vs itself = %d", v, got)
		}
	}
	if CompareBundleVersions("2026.11.09", " 2026.11.09\n") != 0 {
		t.Error("surrounding space changes the comparison")
	}
}
