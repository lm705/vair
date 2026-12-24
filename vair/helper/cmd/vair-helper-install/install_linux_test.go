package main

import (
	"errors"
	"strings"
	"testing"

	"vair/helper/api"
)

const oldDropIn = `# Written by vair-helper-install for alice.
# The group here decides who may talk to the helper's socket, and therefore who
# may ask a root process to build a tunnel. Change it only if you know what that
# means.
[Service]
Group=users
`

func TestTheDropInNamesTheAccount(t *testing.T) {
	alice := account{name: "alice", uid: "1000", group: "users"}
	lookup := func(name string) (account, error) {
		if name != "alice" {
			return account{}, errors.New("no such user")
		}
		return alice, nil
	}
	got, ok := withAccount(oldDropIn, lookup)
	if !ok || got != alice.dropIn() {
		t.Fatalf("ok=%v:\n%s", ok, got)
	}
	for _, line := range []string{"Group=users", "Environment=" + api.AccountVar + "=1000"} {
		if !strings.Contains(got, "\n"+line+"\n") {
			t.Errorf("no line %q in:\n%s", line, got)
		}
	}
	for name, old := range map[string]string{
		"up to date":              got,
		"another group, by hand":  strings.Replace(oldDropIn, "Group=users", "Group=vpn", 1),
		"written by hand":         "[Service]\nGroup=users\n",
		"an account that is gone": strings.Replace(oldDropIn, "alice", "bob", 1),
	} {
		if out, ok := withAccount(old, lookup); ok {
			t.Errorf("%s: changed to\n%s", name, out)
		}
	}
}
