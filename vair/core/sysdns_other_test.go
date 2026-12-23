//go:build !windows

package core

import (
	"slices"
	"testing"
)

func TestParseSearchDomains(t *testing.T) {
	got := parseSearchDomains("# search no\nnameserver 192.0.2.1\nsearch lan  office.example\noptions edns0\ndomain corp.local\nsearch\n")
	if want := []string{"lan", "office.example", "corp.local"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
