package killswitch

import (
	"errors"
	"testing"
	"time"

	"vair/helper/wfp"

	"vair/internal/tunclient"
)

// The tunnel's block refused, the one from before the engine goes: it lets no tunnel
// through, and nothing would take it down. With no adapter yet it stands for the grace.
func TestATunnelsBlockThatIsRefused(t *testing.T) {
	newFakeMachine(t)
	tunclient.SetInstalledForTest(false) // without the service, on any computer
	standing, graces := 0, 0
	t.Cleanup(ChangeMachineForTest(func(m *Machine) {
		m.Open = func(o wfp.BlockOptions) (func(), error) {
			if o.Tunnel != 0 {
				return nil, errors.New("refused")
			}
			standing++
			return func() { standing-- }, nil
		}
		m.After = func(time.Duration, func()) interface{ Stop() bool } { graces++; return time.NewTimer(time.Hour) }
	}))
	t.Cleanup(ReleaseSession)
	EngageStart(Policy{})
	if standing != 1 {
		t.Fatalf("%d blocks before the engine", standing)
	}
	if err := EngageTunnel("vair-7", Policy{}); err == nil || standing != 0 || SessionHeld() {
		t.Errorf("refused: %v, %d standing, held %v", err, standing, SessionHeld())
	}
	EngageStart(Policy{})
	if err := EngageTunnel("no adapter", Policy{}); !errors.Is(err, errNoAdapter) || standing != 1 || graces != 1 {
		t.Errorf("no adapter: %v, %d standing, %d times left for the grace", err, standing, graces)
	}
}
