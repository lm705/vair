package engines

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// What an update of the program brings reaches the folder the engines read:
// xray's databases always, a list when it is newer than the one there. A list
// refreshed since stays, and an earlier version's folder only fills gaps.
func TestShippedRuleSetsReachTheEngines(t *testing.T) {
	shipped, old, dst := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "rulesets")
	now := time.Now().Truncate(time.Second)
	put := func(dir, name, text string, age time.Duration) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	const day = 24 * time.Hour
	put(shipped, "geosite.dat", "the new release's", 5*day)
	put(dst, "geosite.dat", "the first one's", day) // written when Vair was installed
	put(shipped, "geoip-ru.srs", "shipped", 5*day)
	put(dst, "geoip-ru.srs", "refreshed", day)
	put(shipped, "geoip-cn.srs", "shipped", 5*day)
	put(dst, "geoip-cn.srs", "never refreshed", 90*day)
	put(shipped, "gfw.txt", "shipped", 5*day)
	put(old, "gfw.txt", "2.5's", day)
	put(old, "geoip-kz.srs", "2.5's", day)
	put(old, "geosite.dat", "2.5's database", 0)
	put(shipped, "xray.exe", "an engine", day)
	put(dst, ".geosite.dat.tmp-4242", "half", day)

	for range 2 { // the second start changes nothing
		seedRuleSets(dst, []string{"", shipped}, []string{old})
		for name, want := range map[string]string{
			"geosite.dat":  "the new release's",
			"geoip-ru.srs": "refreshed",
			"geoip-cn.srs": "shipped",
			"gfw.txt":      "shipped",
			"geoip-kz.srs": "2.5's",
		} {
			if got, _ := os.ReadFile(filepath.Join(dst, name)); string(got) != want {
				t.Errorf("%s is %q, want %q", name, got, want)
			}
		}
	}
	for _, name := range []string{"xray.exe", ".geosite.dat.tmp-4242"} {
		if fileExists(filepath.Join(dst, name)) {
			t.Errorf("%s is in the rule-set folder", name)
		}
	}
	// Its age is the list's own: it is refreshed when it is due, not a day
	// after the copy.
	if st, err := os.Stat(filepath.Join(dst, "gfw.txt")); err != nil || now.Sub(st.ModTime()) < 4*day {
		t.Error("the copied list passes for a fresh one")
	}
}
