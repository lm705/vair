package core

import (
	"fmt"
	"strings"
	"testing"
)

// The import reads a tab's configurations back in slices so that it can count
// them. The slices have to come out as the whole would: every configuration,
// in order, numbered from zero across the tab — and the count has to start at
// zero, only move forward, and end at the total.
func TestImportedTabsParseInSlicesAsAWhole(t *testing.T) {
	var big []string
	for i := 0; i < 4500; i++ {
		big = append(big, fmt.Sprintf("vless://11111111-1111-1111-1111-111111111111@10.0.%d.%d:443?type=tcp&security=none#n%d", i/250, i%250, i))
	}
	small := []string{"trojan://pw@h1:443#a", "not a config at all", "ss://YWVzLTI1Ni1nY206cHc@h2:8388#b"}
	tabs := []persistedTab{
		{ID: "main", Configs: []string{"vless://ignored@h:1#main"}},
		{ID: "big", Configs: append([]string(nil), big...)},
		{ID: "small", Configs: append([]string(nil), small...)},
		{ID: "empty"},
	}
	var seen [][2]int
	got, total := parseImportedTabs(tabs, func(done, total int) { seen = append(seen, [2]int{done, total}) })

	if total != len(big)+len(small) {
		t.Fatalf("total %d, want %d", total, len(big)+len(small))
	}
	for id, src := range map[string][]string{"big": big, "small": small} {
		whole := parseConfigLines(strings.Join(src, "\n"))
		ents := got[id]
		if len(ents) != len(whole) {
			t.Fatalf("%s: %d entries, want %d", id, len(ents), len(whole))
		}
		for i := range ents {
			if ents[i].Raw != whole[i].Raw || ents[i].Index != i || ents[i].Name != whole[i].Name {
				t.Fatalf("%s[%d] = %q #%d, want %q #%d", id, i, ents[i].Raw, ents[i].Index, whole[i].Raw, i)
			}
		}
	}
	if _, ok := got["main"]; ok {
		t.Error("the main tab's configurations were imported; they come from its sources")
	}
	if len(seen) < 3 || seen[0] != [2]int{0, total} || seen[len(seen)-1] != [2]int{total, total} {
		t.Fatalf("progress %v", seen)
	}
	for i := 1; i < len(seen); i++ {
		if seen[i][0] <= seen[i-1][0] {
			t.Fatalf("progress went back or stood still: %v", seen)
		}
	}
	if tabs[1].Configs != nil {
		t.Error("a parsed tab's raw strings were kept")
	}
}
