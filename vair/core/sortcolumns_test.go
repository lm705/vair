package core

import (
	"sort"
	"testing"
)

// orderOf sorts a copy of the keys with the given mode and returns the resulting
// idx sequence — the order the table would show.
func orderOf(keys []sortKey, mode string) []int {
	cp := append([]sortKey(nil), keys...)
	sort.SliceStable(cp, func(i, j int) bool { return lessKey(&cp[i], &cp[j], mode) })
	out := make([]int, len(cp))
	for i := range cp {
		out[i] = cp[i].idx
	}
	return out
}

func eq(t *testing.T, why string, got, want []int) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: len %d != %d (%v vs %v)", why, len(got), len(want), got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("%s: got %v, want %v", why, got, want)
		}
	}
}

func TestSplitSort(t *testing.T) {
	cases := []struct {
		in    string
		field string
		rev   bool
	}{
		{"", "", false},
		{"idx", "idx", false},
		{"name", "name", false},
		{"name:desc", "name", true},
		{"speed:desc", "speed", true},
		{"ping", "ping", false},
	}
	for _, c := range cases {
		f, r := splitSort(c.in)
		if f != c.field || r != c.rev {
			t.Errorf("splitSort(%q) = (%q,%v), want (%q,%v)", c.in, f, r, c.field, c.rev)
		}
	}
}

// Column sorting: each field sorts in its natural direction, ":desc" reverses,
// and "idx" restores the original order.
func TestColumnSortDirections(t *testing.T) {
	keys := []sortKey{
		{idx: 0, name: "charlie", host: "c.com", chip: "vless", network: "ws", security: "tls", delay: 300, speed: 1.0, sStatus: StatusOK},
		{idx: 1, name: "alpha", host: "a.com", chip: "trojan", network: "grpc", security: "none", delay: 100, speed: 3.0, sStatus: StatusOK},
		{idx: 2, name: "bravo", host: "b.com", chip: "vmess", network: "tcp", security: "reality", delay: 200, speed: 2.0, sStatus: StatusOK},
	}

	eq(t, "idx = original order", orderOf(keys, "idx"), []int{0, 1, 2})
	eq(t, "empty mode = original order", orderOf(keys, ""), []int{0, 1, 2})

	// Text fields: A→Z, then reversed.
	eq(t, "name asc", orderOf(keys, "name"), []int{1, 2, 0})
	eq(t, "name desc", orderOf(keys, "name:desc"), []int{0, 2, 1})
	eq(t, "host asc", orderOf(keys, "host"), []int{1, 2, 0})
	eq(t, "host desc", orderOf(keys, "host:desc"), []int{0, 2, 1})
	eq(t, "type asc", orderOf(keys, "type"), []int{1, 0, 2}) // trojan, vless, vmess
	eq(t, "type desc", orderOf(keys, "type:desc"), []int{2, 0, 1})
	eq(t, "transport asc", orderOf(keys, "transport"), []int{1, 2, 0}) // grpc, tcp, ws
	eq(t, "security asc", orderOf(keys, "security"), []int{1, 2, 0})   // none, reality, tls

	// ping: natural = fastest first; speed: natural = fastest first (descending).
	eq(t, "ping asc (fastest first)", orderOf(keys, "ping"), []int{1, 2, 0})
	eq(t, "ping desc", orderOf(keys, "ping:desc"), []int{0, 2, 1})
	eq(t, "speed natural (fastest first)", orderOf(keys, "speed"), []int{1, 2, 0})
	eq(t, "speed reversed (slowest first)", orderOf(keys, "speed:desc"), []int{0, 2, 1})
}

// Favorites stay pinned to the top no matter the column or direction, and dead
// rows stay below live ones in both ping directions.
func TestColumnSortInvariants(t *testing.T) {
	keys := []sortKey{
		{idx: 0, name: "zulu", fav: true, delay: 500},
		{idx: 1, name: "alpha", delay: 100},
		{idx: 2, name: "mike", delay: -1}, // untested/dead
	}
	for _, mode := range []string{"name", "name:desc", "ping", "ping:desc", "host", "type:desc"} {
		got := orderOf(keys, mode)
		if got[0] != 0 {
			t.Errorf("%s: favorite must stay first, got %v", mode, got)
		}
	}
	// Dead (ping<=0) rows sort after live ones in BOTH directions.
	live := []sortKey{
		{idx: 0, delay: -1},
		{idx: 1, delay: 200},
		{idx: 2, delay: 100},
	}
	eq(t, "ping asc keeps dead last", orderOf(live, "ping"), []int{2, 1, 0})
	eq(t, "ping desc keeps dead last", orderOf(live, "ping:desc"), []int{1, 2, 0})
}

// A re-test whose ping fails marks the speed skipped; the row shows "—". A speed
// left over from the previous run must not keep it among the measured rows —
// that put a dead server at the top of a speed-sorted table after AUTO.
func TestSpeedSortIgnoresLeftoverSpeed(t *testing.T) {
	keys := []sortKey{
		{idx: 0, speed: 9.0, sStatus: StatusSkipped, pStatus: StatusFailed, delay: -1}, // was fastest, down now
		{idx: 1, speed: 3.0, sStatus: StatusOK, pStatus: StatusOK, delay: 100},
		{idx: 2, speed: 7.0, sStatus: StatusFailed, pStatus: StatusOK, delay: 120}, // speed failed this run
		{idx: 3, speed: 5.0, sStatus: StatusOK, pStatus: StatusOK, delay: 90},
	}
	eq(t, "speed natural", orderOf(keys, "speed"), []int{3, 1, 2, 0})
	eq(t, "speed reversed", orderOf(keys, "speed:desc"), []int{1, 3, 2, 0})
}
