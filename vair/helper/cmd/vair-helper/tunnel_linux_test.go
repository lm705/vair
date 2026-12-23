//go:build linux

package main

import (
	"reflect"
	"testing"
)

// What the engine added is what was not there before, and it is deleted by the
// whole of what it says: two rules can share a priority. The table a rule points
// at is emptied only when it has a number — the named ones are the system's. The
// state printed in brackets is no part of a rule: `ip rule del` refuses it, and
// a rule of somebody else's interface that came or went is still the same rule.
func TestAddedRules(t *testing.T) {
	before := []string{"0: from all lookup local", "100: from all iif wg0 lookup 100", "32766: from all lookup main", "32767: from all lookup default"}
	now := []string{
		"0: from all lookup local",
		"100: from all iif wg0 [detached] lookup 100",
		"1: from all fwmark 0x2023 lookup 52817",
		"9001: from all to 172.19.0.0/30 lookup 2022",
		"9002: not from all dport 53 lookup main suppress_prefixlength 0",
		"9002: from all iif vair0 [detached] goto 9010 [unresolved]",
		"32766: from all lookup main",
		"32767: from all lookup default",
	}
	got := addedRules(before, now)
	want := []addedRule{
		{now[2], []string{"pref", "1", "from", "all", "fwmark", "0x2023", "lookup", "52817"}, "52817"},
		{now[3], []string{"pref", "9001", "from", "all", "to", "172.19.0.0/30", "lookup", "2022"}, "2022"},
		{now[4], []string{"pref", "9002", "not", "from", "all", "dport", "53", "lookup", "main", "suppress_prefixlength", "0"}, ""},
		{now[5], []string{"pref", "9002", "from", "all", "iif", "vair0", "goto", "9010"}, ""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if got := addedRules(now, now); len(got) != 0 {
		t.Errorf("rules that were there before: %+v", got)
	}
}

// A start is answered when the interface is there and the engine stayed, or
// with what the engine said before it ended.
func TestAStartWaitsForTheTunnel(t *testing.T) {
	if err := (&tunnel{iface: "lo", exited: make(chan struct{})}).up(); err != nil {
		t.Errorf("an engine that is up: %v", err)
	}
	gone := make(chan struct{})
	close(gone)
	for want, tail := range map[string][]string{
		"FATAL decode config: unknown field":      {"INFO starting", "FATAL decode config: unknown field"},
		"sing-box stopped right after it started": nil,
	} {
		if err := (&tunnel{iface: "lo", exited: gone, tail: tail}).up(); err == nil || err.Error() != want {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}
