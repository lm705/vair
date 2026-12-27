package lists

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"vair/internal/subscription"
)

const panel, other = "https://panel.example.com/sub/secret", "https://other.example.com/key"

// two is a list of two sources: A and B are of the first one, B and C of the second.
func two(t *testing.T, l *Lists) (id string) {
	t.Helper()
	id, err := l.Subscribe(panel)
	must(t, err)
	second, err := l.AddSource(id, " "+other+"\n")
	must(t, err)
	if second != 2 {
		t.Fatalf("the second source is %d", second)
	}
	gives(t, l, id, 1, "A", "B")
	gives(t, l, id, 2, "B", "C")
	return id
}

// gives has a source give servers, each at an address by its name.
func gives(t *testing.T, l *Lists, id string, source int, called ...string) {
	t.Helper()
	var links []string
	for _, n := range called {
		links = append(links, trojan(strings.ToLower(n)+".example.com", n))
	}
	if ok, err := l.Loaded(id, source, links, nil, now); !ok || err != nil {
		t.Fatal(ok, err)
	}
}

// The servers of several sources are one list, in the order of the sources and each
// server once, and one is gone when no source has it any more.
func TestAListOfSeveralSources(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir)
	id := two(t, l)
	is := func(want string) {
		t.Helper()
		for range 2 {
			if got := names(l.Servers(id)); got != want {
				t.Errorf("%s, want %s", got, want)
			}
			l = open(t, dir) // and after a restart
		}
	}
	is("A B C")
	b := l.Servers(id)[1].Key
	l.Measured(id, b, 42, "", now)
	must(t, l.Save(id))
	gives(t, l, id, 1, "D", "A")
	is("D A B C") // the other source has B still
	if s := l.Servers(id)[2]; s.Ms != 42 {
		t.Errorf("what was measured is gone: %+v", s)
	}
	gives(t, l, id, 2, "C")
	is("D A C")

	// What one of them says changes nothing of the other.
	must(t, l.NotLoaded(id, 2, "HTTP 502", now.Add(time.Hour)))
	x, _ := l.Get(id)
	if s, ok := x.Problem(); !ok || s.ID != 2 || s.Problem != "HTTP 502" || x.Sources[0].Problem != "" {
		t.Errorf("%+v", x)
	}
	is("D A C")

	must(t, l.SwitchSource(id, 1, false))
	is("C")
	if _, counts := l.All(); counts[1] != 1 || len(l.Ranked(false, id)) != 1 {
		t.Errorf("a source that is off: %v", counts)
	}
	must(t, l.SwitchSource(id, 1, true))
	is("D A C") // they were kept
	must(t, l.RemoveSource(id, 1))
	is("C")
	if err := l.RemoveSource(id, 2); err != ErrLastSource {
		t.Errorf("the last one: %v", err)
	}
	if ok, _ := l.Loaded(id, 1, []string{trojan("192.0.2.1", "X")}, nil, now); ok {
		t.Error("a removed source has given servers")
	}
	if source, err := l.AddSource(id, panel); source != 3 || err != nil {
		t.Errorf("an ID is used again: %d %v", source, err)
	}
}

func TestWhatIsASource(t *testing.T) {
	l := open(t, t.TempDir())
	id, _ := l.Subscribe(panel)
	for address, want := range map[string]error{
		panel: ErrSourceThere, "": ErrNoAddress, "panel.example.com": ErrNoAddress, trojan("192.0.2.1", "A"): ErrNoAddress,
		"https://a.example.com b": ErrNoAddress, "http://plain.example.com/a": nil, "Https://plain.example.com/b ": nil,
	} {
		if _, err := l.AddSource(id, address); !errors.Is(err, want) {
			t.Errorf("%q: %v", address, err)
		}
	}
	if x, _ := l.Get(id); x.at("https://plain.example.com/b") < 0 {
		t.Errorf("%+v", x.Sources)
	}
	if again, _ := l.Subscribe("http://plain.example.com/a"); again != id {
		t.Error("a second list of the same address")
	}
	if source, _ := l.AddSource(Own, other); source != 0 {
		t.Error("the user's own list has a source")
	}
}

// Whoever was given a list may read it while the sources are loaded.
func TestAGivenListStaysAsItWas(t *testing.T) {
	l := open(t, t.TempDir())
	id := two(t, l)
	was, _ := l.Get(id)
	servers := l.Servers(id)
	must(t, l.NotLoaded(id, 1, "HTTP 502", now))
	must(t, l.SwitchSource(id, 2, false))
	gives(t, l, id, 1, "C", "B")
	if was.Sources[0].Problem != "" || was.Sources[1].Off || names(servers) != "A B C" || !slices.Equal(servers[2].From, []int{2}) {
		t.Errorf("%+v %+v", was, servers)
	}
}

func TestWhenASourceIsDue(t *testing.T) {
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	says := func(hours string) subscription.Meta { return subscription.Meta{UpdateInterval: hours} }
	for name, c := range map[string]struct {
		how  Refresh
		s    Source
		want time.Duration // -1 for never
	}{
		"never loaded":           {Refresh{}, Source{}, 0},
		"loaded today":           {Refresh{}, Source{Updated: ago(5 * time.Hour), Tried: ago(5 * time.Hour)}, 19 * time.Hour},
		"loaded yesterday":       {Refresh{}, Source{Updated: ago(25 * time.Hour), Tried: ago(25 * time.Hour)}, 0},
		"it said how often":      {Refresh{}, Source{Updated: ago(3 * time.Hour), Tried: ago(3 * time.Hour), About: says("4")}, time.Hour},
		"it said too often":      {Refresh{}, Source{Updated: ago(time.Minute), Tried: ago(time.Minute), About: says("0.001")}, 59 * time.Minute},
		"the user said":          {Refresh{Minutes: 30}, Source{Updated: ago(20 * time.Minute), Tried: ago(20 * time.Minute), About: says("4")}, 10 * time.Minute},
		"the user said, passed":  {Refresh{Minutes: 30}, Source{Updated: ago(31 * time.Minute), Tried: ago(31 * time.Minute)}, 0},
		"it failed just now":     {Refresh{}, Source{Updated: ago(48 * time.Hour), Tried: ago(time.Minute)}, 59 * time.Minute},
		"it failed, often asked": {Refresh{Minutes: 15}, Source{Updated: ago(48 * time.Hour), Tried: ago(time.Minute)}, 14 * time.Minute},
		"the clock went back":    {Refresh{}, Source{Updated: now.Add(1000 * time.Hour), Tried: now.Add(1000 * time.Hour)}, 0},
		"the source is off":      {Refresh{}, Source{Off: true}, -1},
		"the refresh is off":     {Refresh{Off: true, Minutes: 30}, Source{}, -1},
	} {
		got, ok := List{Refresh: c.how}.Wait(c.s, now)
		if !ok {
			got = -1
		}
		if got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// The phone sleeps, and the clock that time.Now has besides the calendar with it.
func TestTheTimesAreByTheCalendar(t *testing.T) {
	l := open(t, t.TempDir())
	id, _ := l.Subscribe(panel)
	by := func(what string, times ...time.Time) {
		t.Helper()
		for _, at := range times {
			if at.IsZero() || at != at.Round(0) {
				t.Errorf("%s: %v", what, at)
			}
		}
	}
	_, err := l.Loaded(id, 1, []string{trojan("192.0.2.1", "A")}, nil, time.Now())
	must(t, err)
	x, _ := l.Get(id)
	by("loaded", x.Sources[0].Updated, x.Sources[0].Tried)
	must(t, l.NotLoaded(id, 1, "HTTP 502", time.Now()))
	x, _ = l.Get(id)
	by("not loaded", x.Sources[0].Updated, x.Sources[0].Tried)
}

func TestHowOftenAListIsLoaded(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir)
	id, _ := l.Subscribe(panel)
	for said, want := range map[Refresh]Refresh{
		{Minutes: 60, Test: TestSpeed}:   {Minutes: 60, Test: TestSpeed},
		{Minutes: 1, Test: "everything"}: {Minutes: 15},
		{Minutes: 1 << 40}:               {Minutes: 7 * 24 * 60},
		{Off: true, Minutes: -5}:         {Off: true},
	} {
		must(t, l.SetRefresh(id, said))
		l = open(t, dir)
		if x, _ := l.Get(id); x.Refresh != want {
			t.Errorf("%+v is kept as %+v", said, x.Refresh)
		}
	}
}

// The lists that 0.9 has left: one address beside the name, and servers that say
// nothing of where they are from.
func TestTheListsOfBefore(t *testing.T) {
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "lists.json"), []byte(`{"lists":[{"id":"own"},{"id":"abc","name":"Mine","address":"`+panel+
		`","about":{"title":"Panel","total":5},"updated":"2026-12-25T12:00:00Z","tried":"2026-12-25T13:00:00Z","problem":"HTTP 502"}],"chosen":{"list":"abc"}}`), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "servers-abc.json"), []byte(`[{"link":"`+trojan("a.example.com", "A")+`","ms":42,"starred":true},{"link":"`+trojan("b.example.com", "B")+`"}]`), 0o600))
	l := open(t, dir)
	for range 2 {
		x, _ := l.Get("abc")
		if len(x.Sources) != 1 || x.Sources[0].Address != panel || x.Title() != "Mine" || x.About().Total != 5 || !x.Updated().Equal(now) {
			t.Fatalf("%+v", x)
		}
		if got := l.Servers("abc"); names(got) != "A B" || got[0].Ms != 42 || !got[0].Starred {
			t.Fatalf("%+v", got)
		}
		must(t, l.Rename("abc", "Mine")) // written anew
		must(t, l.Save("abc"))
		l = open(t, dir)
	}
	if again, _ := l.Subscribe(panel); again != "abc" {
		t.Error("the address is not known any more")
	}
	if _, err := l.AddSource("abc", other); err != nil {
		t.Fatal(err)
	}
	gives(t, l, "abc", 2, "C")
	if got := names(l.Servers("abc")); got != "A B C" {
		t.Error(got)
	}
	kept, _ := os.ReadFile(filepath.Join(dir, "lists.json"))
	if strings.Count(string(kept), panel) != 1 {
		t.Errorf("written twice: %s", kept)
	}
}

// What was carried keeps its sources and what the user has set, and a source that is
// here already keeps its own servers.
func TestSourcesAreCarried(t *testing.T) {
	there := open(t, t.TempDir())
	id := two(t, there)
	must(t, there.Rename(id, "Two"))
	must(t, there.SwitchSource(id, 2, false))
	must(t, there.SetRefresh(id, Refresh{Minutes: 30}))
	must(t, there.SetExclusions(id, Exclusions{Rules: []string{"name:a"}}))
	carry := func() ([]Carried, Choice) { // as through the file
		all, chosen := there.Carry()
		text, _ := json.Marshal(all)
		var out []Carried
		must(t, json.Unmarshal(text, &out))
		return out, chosen
	}
	all, chosen := carry()
	if first := all[len(all)-1]; first.Address != panel || first.Updated.IsZero() {
		t.Errorf("for a Vair from before there were several sources: %+v", first.Old)
	}

	l := open(t, t.TempDir())
	if _, subscriptions := l.News(all); subscriptions != 1 {
		t.Errorf("%d subscriptions are new", subscriptions)
	}
	must(t, l.Bring(all, chosen))
	is := func(l *Lists, want string) List {
		t.Helper()
		x, _ := l.Get(l.Same(all)[id])
		must(t, l.SwitchSource(x.ID, 2, true))
		must(t, l.SetExclusions(x.ID, Exclusions{Off: true, Rules: x.Exclude.Rules}))
		if got := names(l.Servers(x.ID)); got != want {
			t.Errorf("%s, want %s", got, want)
		}
		return x
	}
	if x := is(l, "A B C"); x.Title() != "Two" || !x.Sources[1].Off || x.Refresh.Minutes != 30 || x.Exclude.Rules[0] != "name:a" || l.Chosen().List != x.ID {
		t.Errorf("%+v", x)
	}
	if _, subscriptions := l.News(all); subscriptions != 0 {
		t.Error("it is not known here")
	}

	// Here is one of the two, with a newer server.
	l = open(t, t.TempDir())
	mine, _ := l.Subscribe(other)
	gives(t, l, mine, 1, "C", "N")
	must(t, l.SetExclusions(mine, Exclusions{Rules: []string{"name:z"}}))
	must(t, l.Bring(all, chosen))
	x, _ := l.Get(mine)
	if len(x.Sources) != 2 || x.Exclude.Rules[0] != "name:z" || names(l.Servers(mine)) != "C N A B" {
		t.Errorf("%+v %s", x, names(l.Servers(mine)))
	}
	gives(t, l, mine, 2, "A") // the source that has come: B was of it here
	if got := names(l.Servers(mine)); got != "C N A" {
		t.Error(got)
	}
}

// A file of 0.9, with one address beside the name.
func TestAFileOfBefore(t *testing.T) {
	var all []Carried
	must(t, json.Unmarshal([]byte(`[{"id":"own","servers":[{"link":"`+trojan("o.example.com", "O")+`"}]},
		{"id":"abc","address":"`+panel+`","about":{"title":"Panel"},"updated":"2026-12-25T12:00:00Z","servers":[{"link":"`+trojan("a.example.com", "A")+`","starred":true}]},
		{"id":"bad","address":"file:///etc/passwd","servers":[{"link":"`+trojan("x.example.com", "X")+`"}]}]`), &all))
	l := open(t, t.TempDir())
	must(t, l.Bring(all, Choice{List: "abc"}))
	lists, counts := l.All()
	if len(lists) != 2 || counts[0] != 1 || counts[1] != 1 || lists[1].Title() != "Panel" || lists[1].Sources[0].Address != panel || !l.Servers(lists[1].ID)[0].Starred {
		t.Errorf("%+v %v", lists, counts)
	}
	gives(t, l, lists[1].ID, 1, "B")
	if got := names(l.Servers(lists[1].ID)); got != "B" {
		t.Errorf("after it is loaded: %s", got)
	}
}

// Nobody's file makes the user's own list a subscription.
func TestTheOwnListIsNoSubscription(t *testing.T) {
	l := open(t, t.TempDir())
	c := Carried{ID: Own, Name: "Another", Sources: []Source{{ID: 1, Address: panel}}, Refresh: Refresh{Minutes: 30},
		Servers: []CarriedServer{{Link: trojan("a.example.com", "A"), From: []int{1}}}}
	must(t, l.Bring([]Carried{c}, Choice{}))
	if x, _ := l.Get(Own); x.Name != "" || len(x.Sources) != 0 || x.Refresh != (Refresh{}) || names(l.Servers(Own)) != "A" {
		t.Errorf("%+v", x)
	}
}

func TestALongNameIsCut(t *testing.T) {
	s := Read(trojan("a.example.com", strings.Repeat("я", 5000)))
	if len(s.Name) != 300 || len(s.Link) < 5000 {
		t.Errorf("%d of %d", len(s.Name), len(s.Link))
	}
}
