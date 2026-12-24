package sysproxy

import (
	"errors"
	"maps"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"vair/internal/osutil"
)

// What must never go through the proxy. The list used to say "172.16.*", which
// is one of the sixteen second octets in 172.16.0.0/12 — leaving 172.17 through
// 172.31 pointed at the proxy, the tunnel's own address among them.
func TestTheBypassListCoversEveryPrivateAddress(t *testing.T) {
	win := bypassWin(nil)
	matches := func(ip string) bool {
		for _, pat := range win {
			if !strings.HasSuffix(pat, "*") {
				continue
			}
			if strings.HasPrefix(ip, strings.TrimSuffix(pat, "*")) {
				return true
			}
		}
		return false
	}
	for _, ip := range []string{
		"127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.10.20",
		"172.16.0.1", "172.19.0.1", "172.20.30.40", "172.31.255.254",
	} {
		if !matches(ip) {
			t.Errorf("%s is not in the Windows bypass list %v", ip, win)
		}
	}
	// And nothing public is swept in with them.
	for _, ip := range []string{"8.8.8.8", "172.32.0.1", "1.1.1.1"} {
		if matches(ip) {
			t.Errorf("%s is being bypassed, which would send it around the proxy", ip)
		}
	}

	// The unix side says the same thing in prefixes, and every one must parse.
	var sawPrivate bool
	for _, entry := range bypassUnix(nil) {
		if !strings.Contains(entry, "/") {
			continue
		}
		if _, _, err := net.ParseCIDR(entry); err != nil {
			t.Errorf("%q is not a prefix: %v", entry, err)
			continue
		}
		sawPrivate = sawPrivate || entry == "172.16.0.0/12"
	}
	if !sawPrivate {
		t.Errorf("the unix list %v lost 172.16.0.0/12", bypassUnix(nil))
	}
	for _, want := range []string{"169.254.0.0/16"} {
		found := false
		for _, e := range bypassUnix(nil) {
			found = found || e == want
		}
		if !found {
			t.Errorf("the unix list %v is missing %s", bypassUnix(nil), want)
		}
	}
}

// Sites that go around the proxy are named with their subdomains, in each
// system's own spelling.
func TestSitesAreSkippedWithTheirSubdomains(t *testing.T) {
	sites := []string{"youtube.com", "sub.example.org"}
	if got, want := strings.Join(siteBypass(sites, true), " "), "youtube.com *.youtube.com sub.example.org *.sub.example.org"; got != want {
		t.Errorf("Windows skip list = %s, want %s", got, want)
	}
	if got, want := strings.Join(siteBypass(sites, false), " "), "youtube.com .youtube.com sub.example.org .sub.example.org"; got != want {
		t.Errorf("GNOME skip list = %s, want %s", got, want)
	}
}

// The skip list is bounded: a set of sites runs to hundreds of names and WinINET
// stops reading long before that.
func TestTheSiteListIsBounded(t *testing.T) {
	var many []string
	for i := 0; i < 400; i++ {
		many = append(many, "site-number-"+strings.Repeat("x", i%7)+strconv.Itoa(i)+".example.org")
	}
	got := siteBypass(many, true)
	if len(got) == 0 || len(got) >= 2*len(many) {
		t.Fatalf("want a bounded, non-empty list, got %d entries", len(got))
	}
	if n := len(strings.Join(got, ";")); n > siteBypassBudget+64 {
		t.Errorf("skip list is %d characters, over the budget of %d", n, siteBypassBudget)
	}
	if got[0] != many[0] {
		t.Errorf("the list does not start with the first site: %q", got[0])
	}
}

// fakeBackend is a desktop's proxy setting in memory.
type fakeBackend struct {
	now       string   // host:port, or whatever the user had
	refuses   bool     // takes the write, stays as it was (a policy)
	conns     snapshot // the settings of connections that have their own
	setErr    error
	revertErr error
}

func (f *fakeBackend) name() string    { return "fake" }
func (f *fakeBackend) available() bool { return true }
func (f *fakeBackend) read() snapshot {
	s := snapshot{"now": f.now}
	for name, v := range f.conns {
		s[connKey+name] = v
	}
	return s
}
func (f *fakeBackend) set(host string, port int, _ []string) error {
	if !f.refuses {
		f.now = net.JoinHostPort(host, strconv.Itoa(port))
		for name := range f.conns {
			f.conns[name] = f.now
		}
	}
	return f.setErr
}
func (f *fakeBackend) revert(s snapshot) error {
	if f.revertErr == nil {
		f.now = s["now"]
		for name := range f.conns {
			f.conns[name] = s[connKey+name]
		}
	}
	return f.revertErr
}
func (f *fakeBackend) pointsAt(host string, port int) (bool, error) {
	return f.now == net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func withFake(t *testing.T) *fakeBackend {
	t.Helper()
	f := &fakeBackend{now: "proxy.corp.example:3128"}
	oldRoot := osutil.SetAppRootForTest(t.TempDir())
	current = func() backend { return f }
	t.Cleanup(func() {
		current = platform
		applied.Store(0)
		inForce = lock{}
		osutil.SetAppRootForTest(oldRoot)
	})
	return f
}

func hasLock() bool { _, err := os.Stat(lockPath()); return err == nil }

func TestTheUsersProxyComesBack(t *testing.T) {
	f := withFake(t)
	if err := Set(18080, nil); err != nil {
		t.Fatal(err)
	}
	// Another port in the same session: what is read now is our own setting.
	if err := Set(18081, nil); err != nil {
		t.Fatal(err)
	}
	if f.now != "127.0.0.1:18081" || Port() != 18081 || !hasLock() {
		t.Fatalf("now %q, port %d, lock %v", f.now, Port(), hasLock())
	}
	if err := Unset(); err != nil {
		t.Fatal(err)
	}
	if f.now != "proxy.corp.example:3128" || Port() != 0 || hasLock() {
		t.Errorf("after Unset: now %q, port %d, lock %v", f.now, Port(), hasLock())
	}
}

// A connection made while the proxy is ours gets back what it had, and what
// another program wrote over ours meanwhile is still not taken for the user's.
func TestAConnectionMadeSinceIsPutBackToo(t *testing.T) {
	f := withFake(t)
	f.conns = snapshot{"office": "direct"}
	if err := Set(18080, nil); err != nil {
		t.Fatal(err)
	}
	f.now, f.conns["home"] = "hijacker.example:80", "auto"
	if err := Reapply(18080, nil); err != nil {
		t.Fatal(err)
	}
	if f.now != "127.0.0.1:18080" || f.conns["home"] != "127.0.0.1:18080" {
		t.Errorf("after Reapply: now %q, home %q", f.now, f.conns["home"])
	}
	// As after a crash: the file is all there is.
	applied.Store(0)
	inForce = lock{}
	if _, err := ClearStale(); err != nil {
		t.Fatal(err)
	}
	if f.now != "proxy.corp.example:3128" || f.conns["office"] != "direct" || f.conns["home"] != "auto" {
		t.Errorf("after the restore: now %q, connections %v", f.now, f.conns)
	}
}

// Vair ended without a teardown; the next launch has nothing but the file.
func TestTheUsersProxyComesBackAfterACrash(t *testing.T) {
	f := withFake(t)
	if err := Set(18080, nil); err != nil {
		t.Fatal(err)
	}
	applied.Store(0)
	inForce = lock{}
	if held, err := ClearStale(); !held || err != nil {
		t.Fatalf("ClearStale = %v, %v", held, err)
	}
	if f.now != "proxy.corp.example:3128" || hasLock() {
		t.Errorf("now %q, lock %v", f.now, hasLock())
	}
	if held, _ := ClearStale(); held {
		t.Error("cleared twice")
	}
}

// A setting that failed halfway, or that the system did not take, is undone and
// reported, not left behind with the program saying it is in force.
func TestAProxyThatWasNotTakenIsUndone(t *testing.T) {
	for name, breakIt := range map[string]func(*fakeBackend){
		"half written": func(f *fakeBackend) { f.setErr = errors.New("schema missing") },
		"refused":      func(f *fakeBackend) { f.refuses = true },
	} {
		t.Run(name, func(t *testing.T) {
			f := withFake(t)
			breakIt(f)
			if err := Set(18080, nil); err == nil {
				t.Fatal("no error")
			}
			if f.now != "proxy.corp.example:3128" || Port() != 0 || hasLock() {
				t.Errorf("now %q, port %d, lock %v", f.now, Port(), hasLock())
			}
		})
	}
}

// While the machine still points at us the way back is kept for the next try.
func TestAFailedRestoreIsTriedAgain(t *testing.T) {
	f := withFake(t)
	if err := Set(18080, nil); err != nil {
		t.Fatal(err)
	}
	f.revertErr = errors.New("busy")
	if err := Unset(); err == nil || !hasLock() {
		t.Fatalf("Unset = %v, lock %v", err, hasLock())
	}
	f.revertErr = nil
	if held, err := ClearStale(); !held || err != nil || f.now != "proxy.corp.example:3128" || hasLock() {
		t.Errorf("ClearStale = %v, %v; now %q, lock %v", held, err, f.now, hasLock())
	}
}

// The real setting of the desktop the test runs on, there and back. Not on a
// machine somebody is using: VAIR_TEST_SYSPROXY=1 asks for it.
func TestTheRealSettingThereAndBack(t *testing.T) {
	if os.Getenv("VAIR_TEST_SYSPROXY") != "1" {
		t.Skip("changes the desktop's proxy setting; VAIR_TEST_SYSPROXY=1 runs it")
	}
	old := osutil.SetAppRootForTest(t.TempDir())
	defer osutil.SetAppRootForTest(old)
	if !Available() {
		t.Skip("no proxy setting here")
	}
	before := current().read()
	if err := Set(18080, []string{"example.org"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := PointsAt(18080); !ok || err != nil {
		t.Errorf("%s: PointsAt = %v, %v", Backend(), ok, err)
	}
	if err := Unset(); err != nil {
		t.Fatal(err)
	}
	if after := current().read(); !maps.Equal(before, after) {
		t.Errorf("before %v\nafter  %v", before, after)
	}
}
