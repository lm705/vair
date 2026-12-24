package core

import (
	"testing"
)

func mkEntry(idx int, raw string, ping int64, ps Status, speed float64, ss Status) *ConfigEntry {
	return entryOf(EntryData{
		Index: idx, Raw: raw, Name: raw, Host: "h", Port: 443,
		Network: "tcp", Security: "reality", Protocol: "vless",
		Delay: ping, PingStatus: ps, SpeedMBps: speed, SpeedStatus: ss,
	})
}

func rowsOf(raws ...string) []*ConfigEntry {
	var out []*ConfigEntry
	for i, r := range raws {
		out = append(out, mkEntry(i, r, -1, StatusPending, 0, StatusPending))
	}
	return out
}

// A row comes back from the database as it was written, and a result waiting for
// its batch reaches the row it is of.
func TestConfigStore(t *testing.T) {
	s, err := openConfigStore() // under the test root (TestMain)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const tab = "t1"
	entries := []*ConfigEntry{
		mkEntry(0, "vless://u@h:443?type=tcp#zero", -1, StatusPending, 0, StatusPending),
		mkEntry(1, "vless://u@h:443?type=tcp#one", 100, StatusOK, 0, StatusPending),
		mkEntry(2, "vless://u@h:443?type=tcp#two", 50, StatusOK, 20, StatusOK),
		mkEntry(3, "vless://u@h:443?type=tcp#three", -1, StatusFailed, 0, StatusFailed),
	}
	entries[3].PingErr, entries[3].SpeedErr, entries[3].Src = "timeout", "refused", 9
	if err := s.writeEntries(tab, entries); err != nil {
		t.Fatal(err)
	}
	got, err := s.loadTab(tab)
	if err != nil || len(got) != len(entries) {
		t.Fatalf("%d rows (%v)", len(got), err)
	}
	for i := range got {
		if got[i].EntryData != entries[i].EntryData {
			t.Errorf("row %d: %+v, was %+v", i, got[i].EntryData, entries[i].EntryData)
		}
	}

	defer memSetup(tab, entries)()
	entries[0].Delay, entries[0].PingStatus = 30, StatusOK
	entries[1].SpeedMBps, entries[1].SpeedStatus = 99.5, StatusTestingSpeed // cut off
	s.queueResult(tab, entries[0])
	s.queueResult(tab, entries[1])
	s.flushResults()
	after, _ := s.loadTab(tab)
	if after[0].Delay != 30 || after[0].PingStatus != StatusOK {
		t.Errorf("row 0: ping %v, %v", after[0].Delay, after[0].PingStatus)
	}
	if after[1].SpeedMBps != 99.5 || after[1].SpeedStatus != StatusPending {
		t.Errorf("row 1: speed %v, %v", after[1].SpeedMBps, after[1].SpeedStatus)
	}
}

// A tab deleted while its rows were still being removed does not come back as
// "Recovered N" on the next start: its rows are removed.
func TestATabBeingDeletedIsNotRecovered(t *testing.T) {
	s, err := openConfigStore()
	if err != nil {
		t.Fatal(err)
	}
	prev := store
	store = s
	state.mu.Lock()
	prevTabs := state.tabs
	state.tabs = []Tab{{ID: "main", IsMain: true}}
	state.mu.Unlock()
	t.Cleanup(func() {
		store = prev
		s.Close()
		state.mu.Lock()
		state.tabs = prevTabs
		state.mu.Unlock()
		markTabDeleting("gone", false)
	})
	if err := s.writeEntries("gone", rowsOf("vless://u@c:443?type=tcp#C")); err != nil {
		t.Fatal(err)
	}
	markTabDeleting("gone", true)
	recoverOrphanTabs()
	if TabDetail("gone").ID != "" {
		t.Error("the deleted tab came back")
	}
	if n, _ := s.Count("gone"); n != 0 {
		t.Errorf("%d rows left", n)
	}
	if len(tabsBeingDeleted()) != 0 {
		t.Error("still marked as being deleted")
	}
}
