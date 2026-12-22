package winsys

import (
	"runtime"
	"testing"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// firstRuleName reads the name of some rule the firewall holds, through the
// same interface RuleExists asks — the test needs a name that is certainly
// there without creating one, which would take administrator rights.
func firstRuleName(t *testing.T) string {
	t.Helper()
	ch := make(chan string, 1)
	go func() {
		runtime.LockOSThread()
		name := ""
		defer func() { ch <- name }()
		if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
			return
		}
		defer ole.CoUninitialize()
		unk, err := oleutil.CreateObject("HNetCfg.FwPolicy2")
		if err != nil {
			return
		}
		defer unk.Release()
		policy, err := unk.QueryInterface(ole.IID_IDispatch)
		if err != nil {
			return
		}
		defer policy.Release()
		rulesV, err := oleutil.GetProperty(policy, "Rules")
		if err != nil {
			return
		}
		defer rulesV.Clear() //nolint:errcheck
		errStop := ole.NewError(1)
		_ = oleutil.ForEach(rulesV.ToIDispatch(), func(v *ole.VARIANT) error {
			rule := v.ToIDispatch()
			n, err := oleutil.GetProperty(rule, "Name")
			if err != nil {
				return nil
			}
			if s := n.ToString(); s != "" {
				name = s
				return errStop
			}
			return nil
		})
	}()
	return <-ch
}

// A name the firewall does not hold is a known "no" — the answer that lets a
// cleanup skip its launch — and a name it does hold is a "yes".
func TestRuleExistsTellsPresentFromAbsent(t *testing.T) {
	if e, k := RuleExists("vair-test-there-is-no-rule-by-this-name-7f3a"); e || !k {
		t.Fatalf("absent rule: exists=%v known=%v", e, k)
	}
	name := firstRuleName(t)
	if name == "" {
		t.Skip("the firewall holds no rule this account can read")
	}
	if e, k := RuleExists(name); !e || !k {
		t.Fatalf("rule %q: exists=%v known=%v", name, e, k)
	}
}

// The question is asked over and over — at every start and every teardown —
// and each time on a thread of its own; nothing may build up.
func TestRuleExistsRepeatedly(t *testing.T) {
	for i := 0; i < 50; i++ {
		if _, k := RuleExists("vair-test-repeat"); !k {
			t.Fatalf("run %d: the firewall could not be asked", i)
		}
	}
}
