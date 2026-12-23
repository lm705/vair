//go:build linux

package main

import "testing"

// The service is one account's and root's, whoever else the socket's group lets
// in; with no account named it is the group's, and a name that is no uid is an
// error, not an open door.
func TestTheServiceIsOneAccounts(t *testing.T) {
	srv := &server{account: "1000"}
	for uid, want := range map[string]bool{"1000": true, "0": true, "1001": false, "": false} {
		if srv.serves(uid) != want {
			t.Errorf("uid %q: served %v, want %v", uid, !want, want)
		}
	}
	if !(&server{}).serves("1001") {
		t.Error("with no account named the group is refused")
	}
	for _, bad := range []string{"alice", "-1", "1000 ", "4294967296"} {
		if _, err := servedAccount(bad); err == nil {
			t.Errorf("%q taken for a uid", bad)
		}
	}
	if a, err := servedAccount("1000"); err != nil || a != "1000" {
		t.Errorf("%q, %v", a, err)
	}
}
