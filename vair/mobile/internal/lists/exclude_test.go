package lists

import (
	"slices"
	"testing"
)

// The excluded servers are nowhere: not among the servers, nor counted, nor Auto's,
// nor removed with the dead. And they are back when the rules are off.
func TestExcludedServersAreHidden(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir)
	id := two(t, l)
	for _, s := range l.Servers(id) {
		l.Measured(id, s.Key, 0, "timeout", now)
	}
	must(t, l.SetExclusions(id, Exclusions{Rules: []string{" ", "name: b ", "NAME:B", "host:c.example", "type:"}}))
	for range 2 {
		x, _ := l.Get(id)
		if !slices.Equal(x.Exclude.Rules, []string{"name:b", "host:c.example"}) {
			t.Errorf("%q", x.Exclude.Rules)
		}
		if got := names(l.Servers(id)); got != "A" {
			t.Error(got)
		}
		if all, hidden := l.Unfiltered(id); names(all) != "A B C" || hidden != 2 {
			t.Errorf("%s, %d hidden", names(all), hidden)
		}
		if _, counts := l.All(); counts[1] != 1 || l.Dead(id) != 1 || len(l.Ranked(false, id)) != 1 {
			t.Errorf("%v, %d dead", counts, l.Dead(id))
		}
		must(t, l.Save(id))
		l = open(t, dir) // and after a restart
	}
	must(t, l.RemoveDead(id))
	x, _ := l.Get(id)
	must(t, l.SetExclusions(id, Exclusions{Off: true, Rules: x.Exclude.Rules}))
	if got := names(l.Servers(id)); got != "B C" {
		t.Errorf("without the rules: %s", got)
	}
	// A server of another name is chosen again only among the ones that are shown.
	must(t, l.SetExclusions(id, Exclusions{}))
	c := l.Servers(id)[1]
	_, _ = l.Choose(id, c.Key)
	must(t, l.SetExclusions(id, Exclusions{Rules: []string{"host:new"}}))
	if ok, err := l.Loaded(id, 2, []string{trojan("new.example.com", "C")}, nil, now); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if got := l.Chosen(); got.Key != c.Key {
		t.Errorf("chosen: %+v", got)
	}
}

func TestTheUsersOwnListHasExclusions(t *testing.T) {
	l := open(t, t.TempDir())
	_, _, err := l.Add([]string{trojan("192.0.2.1", "A"), "vless://00000000-0000-4000-8000-000000000001@192.0.2.2:443?type=ws&security=tls#B"})
	must(t, err)
	for rule, want := range map[string]string{"type:trojan": "B", "transport:ws": "A", "security:tls": "", "type:ss": "A B"} {
		must(t, l.SetExclusions(Own, Exclusions{Rules: []string{rule}}))
		if got := names(l.Servers(Own)); got != want {
			t.Errorf("%s: %q, want %q", rule, got, want)
		}
	}
}

// Ten thousand servers are filtered with every look at them.
func TestManyServersAreFilteredFast(t *testing.T) {
	x := List{ID: Own, Exclude: Exclusions{Rules: []string{"name:nothing", "type:ss", "host:nowhere"}}}
	for range atMost {
		x.servers = append(x.servers, Read(trojan("192.0.2.1", "Some server of a long name")))
	}
	if n := testing.Benchmark(func(b *testing.B) {
		for b.Loop() {
			for range x.shown() {
			}
		}
	}).NsPerOp(); n > 100e6 {
		t.Errorf("%d ms", n/1e6)
	} else {
		t.Logf("%.1f ms", float64(n)/1e6)
	}
}
