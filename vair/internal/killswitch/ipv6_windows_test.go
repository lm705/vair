package killswitch

import (
	"errors"
	"strings"
	"testing"

	"vair/helper/wfp"
)

// The portable copy's own tunnel: IPv6 is kept in by a block that names it and
// goes when the session says so, apart from the kill-switch's.
func TestThePortableCopyKeepsIPv6In(t *testing.T) {
	newFakeMachine(t)
	var open []wfp.BlockOptions
	var fail error
	t.Cleanup(ChangeMachineForTest(func(m *Machine) {
		m.Open = func(o wfp.BlockOptions) (func(), error) {
			if fail != nil {
				return nil, fail
			}
			open = append(open, o)
			return func() { open = nil }, nil
		}
	}))
	end, err := BlockIPv6("vair-7", Policy{Apps: []string{`C:\vair\Vair.exe`}, V6Around: true, Servers: []string{"2001:db8::1", "example.com"}})
	if err != nil || len(open) != 1 || !open[0].OnlyIPv6 || open[0].Tunnel != 7 || open[0].V6Around || len(open[0].Servers) != 1 || len(open[0].Apps) != 1 {
		t.Fatalf("the block: %+v", open)
	}
	if SessionHeld() {
		t.Error("it is shown as the kill-switch's block")
	}
	end()
	if open != nil {
		t.Error("it outlives the tunnel")
	}
	var said string
	old := Logf
	Logf = func(level, format string, _ ...interface{}) { said = level + format }
	defer func() { Logf = old }()
	fail = errors.New("refused")
	end, err = BlockIPv6("vair-7", Policy{})
	end()
	if err == nil || !strings.HasPrefix(said, "error") {
		t.Errorf("a block that could not be put up: %v, %q", err, said)
	}
}
