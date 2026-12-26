package lists

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vair/internal/subscription"
)

func trojan(host, name string) string { return "trojan://p@" + host + ":443?sni=example.com#" + name }

func open(t *testing.T, dir string) *Lists {
	t.Helper()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func names(servers []Server) string {
	var out []string
	for _, s := range servers {
		out = append(out, s.Name)
	}
	return strings.Join(out, " ")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var now = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

// Everything is there after a restart: the servers, what was measured, and
// which one is chosen.
func TestAllIsKept(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vair")
	l := open(t, dir)
	found, added, err := l.Add([]string{trojan("192.0.2.1", "A"), trojan("192.0.2.2", "B"), trojan("192.0.2.1", "again"), "trojan://nothing"})
	if found != 4 || added != 3 || err != nil {
		t.Fatalf("found %d, added %d, %v", found, added, err)
	}
	id, err := l.Subscribe("https://panel.example.com/sub/secret")
	must(t, err)
	if again, _ := l.Subscribe("https://panel.example.com/sub/secret"); again != id {
		t.Error("the same subscription twice")
	}
	_, err = l.Loaded(id, []string{trojan("192.0.2.3", "C"), trojan("192.0.2.4", "")}, &subscription.Meta{Title: "Panel", Total: 5}, now)
	must(t, err)
	c := l.Servers(id)[0]
	l.Measured(id, c.Key, 42, "", now)
	must(t, l.Save(id))
	if ok, err := l.Choose(id, c.Key); !ok || err != nil {
		t.Fatal(ok, err)
	}

	l = open(t, dir)
	lists, counts := l.All()
	if len(lists) != 2 || counts[0] != 3 || counts[1] != 2 || lists[1].Title() != "Panel" || lists[1].About.Total != 5 || !lists[1].Updated.Equal(now) {
		t.Errorf("%+v %v", lists, counts)
	}
	if got := l.Servers(id); got[0].Ms != 42 || got[1].Name != "192.0.2.4:443" || got[0].Protocol != "trojan" {
		t.Errorf("%+v", got)
	}
	if own := l.Servers(Own); own[2].Broken == "" || own[0].Broken != "" {
		t.Errorf("%+v", own)
	}
	if got := l.Chosen(); got != (Choice{id, c.Key, c.Link}) {
		t.Errorf("chosen %+v", got)
	}
}

// What was added first is what Connect connects to, with nothing chosen yet.
func TestTheFirstOneIsChosen(t *testing.T) {
	l := open(t, t.TempDir())
	_, _, err := l.Add([]string{"trojan://nothing", trojan("192.0.2.1", "A"), trojan("192.0.2.2", "B")})
	must(t, err)
	if got := l.Chosen(); got.List != Own || got.Link != trojan("192.0.2.1", "A") {
		t.Errorf("%+v", got)
	}
	l = open(t, t.TempDir())
	id, _ := l.Subscribe("https://panel.example.com/a")
	if got := l.Chosen(); got != (Choice{List: id}) {
		t.Errorf("a subscription: %+v", got)
	}
	must(t, l.Remove(id))
	if got := l.Chosen(); got != (Choice{}) {
		t.Errorf("removed: %+v", got)
	}
}

// A subscription loaded anew: a server that is still there keeps what was
// measured, under another name too, and the chosen one stays chosen.
func TestASubscriptionIsLoadedAnew(t *testing.T) {
	l := open(t, t.TempDir())
	id, _ := l.Subscribe("https://panel.example.com/a")
	load := func(links ...string) {
		t.Helper()
		if ok, err := l.Loaded(id, links, nil, now); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	load(trojan("192.0.2.1", "A"), trojan("192.0.2.2", "B"))
	a := l.Servers(id)[0]
	l.Measured(id, a.Key, 30, "", now)
	_, _ = l.Choose(id, a.Key)

	load(trojan("192.0.2.2", "B"), trojan("192.0.2.1", "Renamed"), trojan("192.0.2.1", "twice"))
	if got := l.Servers(id); len(got) != 2 || got[1].Ms != 30 || got[1].Name != "Renamed" {
		t.Errorf("%+v", got)
	}
	if got := l.Chosen(); got.Key != a.Key || !strings.HasSuffix(got.Link, "Renamed") {
		t.Errorf("chosen under another name: %+v", got)
	}

	load(trojan("192.0.2.9", "Renamed"), trojan("192.0.2.2", "B")) // another address
	if got := l.Chosen(); got.Link != trojan("192.0.2.9", "Renamed") {
		t.Errorf("chosen at another address: %+v", got)
	}
	load(trojan("192.0.2.7", "Renamed"), trojan("192.0.2.8", "Renamed")) // which of them?
	if got := l.Chosen(); got.Link != trojan("192.0.2.9", "Renamed") {
		t.Errorf("chosen of two: %+v", got)
	}

	must(t, l.NotLoaded(id, "HTTP 502", now.Add(time.Hour)))
	if x, _ := l.Get(id); x.Problem != "HTTP 502" || !x.Updated.Equal(now) || len(l.Servers(id)) != 2 {
		t.Errorf("after a failure: %+v", x)
	}
	must(t, l.Remove(id))
	if ok, _ := l.Loaded(id, []string{trojan("192.0.2.1", "A")}, nil, now); ok {
		t.Error("a removed subscription came back")
	}
}

func TestRanked(t *testing.T) {
	l := open(t, t.TempDir())
	var links []string
	for _, n := range []string{"slow", "dead", "new", "fast", "deader", "newer"} {
		links = append(links, trojan(n+".example.com", n))
	}
	_, _, err := l.Add(append(links, "trojan://nothing"))
	must(t, err)
	s := l.Servers(Own)
	l.Measured(Own, s[0].Key, 300, "", now)
	l.Measured(Own, s[1].Key, 0, "timeout", now)
	l.Measured(Own, s[3].Key, 20, "", now)
	l.Measured(Own, s[4].Key, 0, "timeout", now.Add(-time.Hour))
	ranked := func(bySpeed bool, ids ...string) string {
		var out []Server
		for _, s := range l.Ranked(bySpeed, ids...) {
			out = append(out, s.Server)
		}
		return names(out)
	}
	if got := ranked(false, Own); got != "fast slow new newer deader dead" {
		t.Error(got)
	}
	l.Note(Own, s[0].Key, func(k *Known) { k.Speed = 90 })
	if got := ranked(true, Own); got != "slow fast new newer deader dead" {
		t.Errorf("by speed: %s", got)
	}
	// Of two lists, with a server that is in both.
	id, _ := l.Subscribe("https://panel.example.com/a")
	_, _ = l.Loaded(id, []string{trojan("slow.example.com", "again"), trojan("other.example.com", "other")}, nil, now)
	l.Measured(id, l.Servers(id)[1].Key, 100, "", now)
	if got := ranked(false, Own, id); got != "fast other slow new newer deader dead" {
		t.Errorf("of two lists: %s", got)
	}
}

// The dead are removed, but for what the user wants all the same.
func TestTheDeadAreRemoved(t *testing.T) {
	l := open(t, t.TempDir())
	id, _ := l.Subscribe("https://panel.example.com/a")
	links := []string{trojan("192.0.2.1", "works"), trojan("192.0.2.2", "dead"), trojan("192.0.2.3", "chosen"), trojan("192.0.2.4", "starred"), trojan("192.0.2.5", "new"), "trojan://nothing"}
	_, _ = l.Loaded(id, links, nil, now)
	for i, s := range l.Servers(id)[:4] {
		l.Measured(id, s.Key, map[int]int64{0: 20}[i], "", now)
	}
	_, _ = l.Choose(id, l.Servers(id)[2].Key)
	l.Note(id, l.Servers(id)[3].Key, func(k *Known) { k.Starred = true })
	if n := l.Dead(id); n != 2 {
		t.Errorf("%d are dead", n)
	}
	must(t, l.RemoveDead(id))
	if got := names(l.Servers(id)); got != "works chosen starred new" || l.Dead(id) != 0 {
		t.Error(got)
	}
	_, _ = l.Loaded(id, links, nil, now)
	if s := l.Servers(id); len(s) != 6 || !s[3].Starred || len(s[0].Past) != 1 {
		t.Errorf("loaded anew: %+v", s)
	}
}

func TestThePastIsShort(t *testing.T) {
	l := open(t, t.TempDir())
	_, _, _ = l.Add([]string{trojan("192.0.2.1", "one")})
	key := l.Servers(Own)[0].Key
	for i := range pastMost + 5 {
		l.Measured(Own, key, int64(i+1), "", now)
	}
	if past := l.Servers(Own)[0].Past; len(past) != pastMost || past[0] != 6 || past[pastMost-1] != pastMost+5 {
		t.Error(past)
	}
}

func TestWhenASubscriptionIsDue(t *testing.T) {
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	for name, c := range map[string]struct {
		l    List
		want bool
	}{
		"the user's own":      {List{ID: Own}, false},
		"never loaded":        {List{Address: "https://example.com"}, true},
		"loaded today":        {List{Address: "a", Updated: ago(5 * time.Hour), Tried: ago(5 * time.Hour)}, false},
		"loaded yesterday":    {List{Address: "a", Updated: ago(25 * time.Hour), Tried: ago(25 * time.Hour)}, true},
		"it said how often":   {List{Address: "a", Updated: ago(5 * time.Hour), Tried: ago(5 * time.Hour), About: subscription.Meta{UpdateInterval: "4"}}, true},
		"too often":           {List{Address: "a", Updated: ago(time.Minute), Tried: ago(time.Minute), About: subscription.Meta{UpdateInterval: "0.001"}}, false},
		"it failed just now":  {List{Address: "a", Updated: ago(48 * time.Hour), Tried: ago(time.Minute)}, false},
		"the clock went back": {List{Address: "a", Updated: now.Add(1000 * time.Hour), Tried: now.Add(1000 * time.Hour)}, true},
	} {
		if got := c.l.Due(now); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A file cut short does not take the other lists with it, and is there to be
// looked at.
func TestADamagedFile(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir)
	_, _, err := l.Add([]string{trojan("192.0.2.1", "A")})
	must(t, err)
	id, _ := l.Subscribe("https://panel.example.com/a")
	_, err = l.Loaded(id, []string{trojan("192.0.2.2", "B")}, nil, now)
	must(t, err)
	must(t, os.WriteFile(l.serversFile(id), []byte(`[{"link":"tro`), 0o600))
	l, err = Open(dir)
	if err == nil || l == nil || len(l.Servers(Own)) != 1 || len(l.Servers(id)) != 0 {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "192.0.2") {
		t.Errorf("the error shows a server: %v", err)
	}
	if _, err := os.Stat(l.serversFile(id) + ".broken"); err != nil {
		t.Error(err)
	}
}

func TestALongListIsCut(t *testing.T) {
	l := open(t, t.TempDir())
	var links []string
	for i := range atMost + 5 {
		links = append(links, trojan(fmt.Sprintf("s%d.example.com", i), "S"))
	}
	began := time.Now()
	if _, added, err := l.Add(links); added != atMost || err != nil {
		t.Error(added, err)
	}
	t.Logf("%d servers in %v", atMost, time.Since(began))
}

// A changed server is in the place of the old one, and the choice goes with it. One
// of a subscription stays there as it is.
func TestAServerIsEdited(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir)
	_, _, err := l.Add([]string{trojan("192.0.2.1", "A"), trojan("192.0.2.2", "B"), trojan("192.0.2.3", "C")})
	must(t, err)
	b := l.Servers(Own)[1]
	l.Measured(Own, b.Key, 42, "", now)
	l.Note(Own, b.Key, func(k *Known) { k.Starred = true })
	_, err = l.Choose(Own, b.Key)
	must(t, err)
	edit := func(id, key, raw string, renamed bool) Placed {
		t.Helper()
		s, ok, err := l.Edit(id, key, raw, renamed)
		if !ok || err != nil {
			t.Fatal(ok, err)
		}
		return s
	}
	if s := edit(Own, b.Key, trojan("192.0.2.2", "Other"), true); s.Key != b.Key || s.Ms != 42 || !s.Starred || l.Chosen().Key != b.Key {
		t.Errorf("another name: %+v", s)
	}
	s := edit(Own, b.Key, trojan("192.0.2.9", "Other"), false)
	if s.Key == b.Key || s.Ms != 0 || !s.Tested.IsZero() || !s.Starred || l.Chosen().Key != s.Key || l.Chosen().Link != s.Link {
		t.Errorf("another address: %+v, chosen %+v", s, l.Chosen())
	}
	if _, _, err := l.Edit(Own, s.Key, trojan("192.0.2.1", "Other"), false); err != ErrThere {
		t.Errorf("one that is there: %v", err)
	}
	if _, ok, err := l.Edit(Own, b.Key, trojan("192.0.2.8", ""), false); ok || err != nil {
		t.Errorf("one that is gone: %v %v", ok, err)
	}

	id, err := l.Subscribe("https://panel.example.com/sub/secret")
	must(t, err)
	_, err = l.Loaded(id, []string{trojan("192.0.2.4", "D"), trojan("192.0.2.5", "E")}, nil, now)
	must(t, err)
	d := l.Servers(id)[0]
	_, err = l.Choose(id, d.Key)
	must(t, err)
	mine := edit(id, d.Key, trojan("192.0.2.44", "D"), false)
	if c := l.Chosen(); c.List != Own || c.Key != mine.Key {
		t.Errorf("chosen: %+v", c)
	}
	edit(id, l.Servers(id)[1].Key, trojan("192.0.2.55", "E2"), false)
	if l.Chosen().Key != mine.Key {
		t.Error("the choice went with another server")
	}
	for range 2 {
		if own, of := names(l.Servers(Own)), names(l.Servers(id)); own != "A Other C D E2" || of != "D E" {
			t.Errorf("%s; %s", own, of)
		}
		l = open(t, dir) // and after a restart
	}
}
