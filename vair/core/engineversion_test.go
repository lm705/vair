package core

import "testing"

// The line the engine actually prints, and the shapes a build from source can
// print instead. Only the two numbers that decide compatibility are read.
func TestSingboxVersionIsReadFromWhatTheEnginePrints(t *testing.T) {
	cases := []struct {
		out          string
		major, minor int
		ok           bool
	}{
		{"sing-box version 1.13.16\n\nEnvironment: go1.26.5 windows/amd64\n", 1, 13, true},
		{"sing-box version 1.14.0", 1, 14, true},
		{"sing-box version v1.16.2", 1, 16, true},
		{"sing-box version 2.0.0-beta.3", 2, 0, true},
		{"", 0, 0, false},
		{"sing-box", 0, 0, false},
	}
	for _, c := range cases {
		major, minor, ok := parseSingboxVersion(c.out)
		if ok != c.ok || major != c.major || minor != c.minor {
			t.Errorf("%q → %d.%d ok=%v, want %d.%d ok=%v", c.out, major, minor, ok, c.major, c.minor, c.ok)
		}
	}
}

// independent_cache is what the version is read for: the engines that need it
// must be given it, and the engine that removed it must not be.
//
// Unknown counts as "needs it" — the key is what every engine up to 1.13
// requires to keep the direct and the tunnelled resolver from sharing one
// cache, and dropping it on an engine we could not identify would silently
// change how split routing resolves names.
func TestTheDNSCacheKeyFollowsTheEngineThatWillReadIt(t *testing.T) {
	major, minor, known := singboxVer.major, singboxVer.minor, singboxVer.known
	t.Cleanup(func() {
		singboxVer.Lock()
		singboxVer.major, singboxVer.minor, singboxVer.known = major, minor, known
		singboxVer.Unlock()
	})
	set := func(major, minor int, known bool) {
		singboxVer.Lock()
		singboxVer.major, singboxVer.minor, singboxVer.known = major, minor, known
		singboxVer.Unlock()
	}

	set(0, 0, false)
	if !dnsIndependentCache() {
		t.Error("an unidentified engine should still be given the key")
	}
	set(1, 13, true)
	if !dnsIndependentCache() {
		t.Error("1.13 needs the key")
	}
	set(1, 14, true)
	if dnsIndependentCache() {
		t.Error("1.14 deprecated the key — it should be left out")
	}
	set(1, 16, true)
	if dnsIndependentCache() {
		t.Error("1.16 refuses to start with the key")
	}
	set(2, 0, true)
	if dnsIndependentCache() {
		t.Error("a later major should not get the key back")
	}

	// And the block that carries it reflects the same decision.
	set(1, 13, true)
	if _, has := buildDNSBlock(false, false)["independent_cache"]; !has {
		t.Error("the DNS block for 1.13 does not carry the key")
	}
	set(1, 14, true)
	if _, has := buildDNSBlock(false, false)["independent_cache"]; has {
		t.Error("the DNS block for 1.14 still carries the key")
	}
}
