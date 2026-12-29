package core

import (
	"context"
	"testing"
)

// legTo is a session's forwarders in front of an engine on one port.
func legTo(port int) *legSwitch {
	l := newLeg("test")
	l.http, l.socks = port, port
	return newLegSwitch(l)
}

// A session that has found no free port for Vair's own requests goes on without one,
// and a question to its server has no way then.
func TestAServerThatCannotBeAsked(t *testing.T) {
	if ok, why := newLeg("test").answers(context.Background(), "https://example.com/"); ok || why == "" {
		t.Errorf("answered: %v, %q", ok, why)
	}
}
