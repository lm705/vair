package wfp

import (
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The keys of the standing blocks meet neither each other nor the persistent
// set's.
func TestStandingKeysAreTheirOwn(t *testing.T) {
	seen := map[windows.GUID]bool{ProviderKey: true, SublayerKey: true}
	for i := 0; i < MaxFilters; i++ {
		seen[FilterKey(i)] = true
	}
	for set := 0; set < standingSets; set++ {
		for n := -1; n < MaxFilters; n++ {
			k := standingKey(set, n)
			if seen[k] {
				t.Fatalf("set %d, filter %d: the key is taken", set, n)
			}
			seen[k] = true
		}
	}
}

// A standing block on this machine's own network: it holds after the process
// that put it up is gone, the next one finds it, and it comes down. Set
// VAIR_TEST_FIREWALL=1, elevated, in a test VM.
func TestAStandingBlockOutlivesItsProcess(t *testing.T) {
	if os.Getenv("VAIR_TEST_FIREWALL") != "1" {
		t.Skip("blocks the network: set VAIR_TEST_FIREWALL=1 (elevated, test machine only)")
	}
	reach := func() bool {
		c, err := net.DialTimeout("tcp4", "1.1.1.1:443", 3*time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	}
	if !reach() {
		t.Skip("no network here")
	}
	died := func() {
		bypass.Lock()
		defer bypass.Unlock()
		standingUsed = [standingSets]bool{}
		clear(bypass.sessions)
	}
	if _, err := OpenStanding(BlockOptions{LAN: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		died()
		if down, _ := TakeStanding(); down != nil {
			down()
		}
	})
	if reach() {
		t.Fatal("the block lets this program out")
	}
	died()
	if reach() {
		t.Fatal("the block went with its process")
	}
	down, err := TakeStanding()
	if err != nil || down == nil {
		t.Fatalf("not found: %v", err)
	}
	// The next session's goes up while it stands, and the bypass starting
	// replaces that one.
	next, err := OpenStanding(BlockOptions{LAN: true})
	if err != nil {
		t.Fatal(err)
	}
	down()
	if err := SetBypass(Bypass{TCP: []PortRange{{443, 443}}}); err != nil {
		t.Fatal(err)
	}
	if reach() {
		t.Error("open between the blocks")
	}
	if err := SetBypass(Bypass{}); err != nil {
		t.Fatal(err)
	}
	next()
	if !reach() {
		t.Error("still blocked after every block came down")
	}
	died()
	if down, err := TakeStanding(); err != nil || down != nil {
		t.Errorf("something is left: %v", err)
	}
}
