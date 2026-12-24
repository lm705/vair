package core

import "testing"

func dedupEntry(name, raw string) *ConfigEntry {
	return entryOf(EntryData{Name: name, Raw: raw, Protocol: "vless", Host: "a.example.com", Network: "tcp", Security: "reality"})
}

// Of a set of duplicates the copy the exclude filter shows is the one kept,
// even when a hidden copy comes first; with every copy hidden, the first.
func TestDedupKeepsTheVisibleCopy(t *testing.T) {
	const a = "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=reality&type=tcp"
	const b = "vless://22222222-2222-2222-2222-222222222222@b.example.com:443?security=reality&type=tcp"
	hiddenA := dedupEntry("RU hidden", a+"#RU hidden")
	shownA := dedupEntry("NL shown", a+"#NL shown")
	hiddenB1 := dedupEntry("RU one", b+"#RU one")
	hiddenB2 := dedupEntry("RU two", b+"#RU two")
	rules := []string{"name:ru"}

	out := dedupByBody([]*ConfigEntry{hiddenA, hiddenB1, shownA, hiddenB2}, rules)
	if len(out) != 2 {
		t.Fatalf("kept %d entries, want 2", len(out))
	}
	if out[0] != hiddenB1 || out[1] != shownA {
		t.Errorf("kept %q and %q, want %q (first of an all-hidden set) and %q (the shown copy), in input order",
			out[0].Name, out[1].Name, hiddenB1.Name, shownA.Name)
	}

	// Without a filter: the first of each set, as before.
	out = dedupByBody([]*ConfigEntry{hiddenA, hiddenB1, shownA, hiddenB2}, nil)
	if len(out) != 2 || out[0] != hiddenA || out[1] != hiddenB1 {
		t.Errorf("without a filter the first copy of each set must be kept")
	}
}
