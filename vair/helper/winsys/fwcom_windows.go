package winsys

import (
	"errors"
	"runtime"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// Asking Windows Firewall whether a rule is there, without starting anything.
//
// Every cleanup of ours is a removal by name — the engine's inbound rule, the
// rule sing-box registers for itself, the web-interface and LAN-proxy rules —
// and they ran at every start of the service and after every disconnect,
// whether the rule was there or not: a PowerShell or netsh launch from a
// SYSTEM service each time, most of them removing nothing. That pattern is
// exactly what behaviour monitors flag. The firewall's own COM interface
// answers the question in-process, so the launch happens only when there is
// something to remove, and does what it always did.

// hrNotFound is what INetFwRules.Item answers for a name it does not hold:
// HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND).
const hrNotFound = 0x80070002

// sFalse is CoInitializeEx's "this thread was already initialised" — success,
// and still to be balanced by CoUninitialize.
const sFalse = 1

// RuleExists says whether Windows Firewall holds a rule under this name — the
// name netsh and the Windows Firewall console show, DisplayName to PowerShell.
// known is false when the firewall could not be asked; callers then do what
// they did before there was a question, so a failure here costs a launch and
// never a rule left behind.
func RuleExists(name string) (exists, known bool) {
	type answer struct{ exists, known bool }
	ch := make(chan answer, 1)
	go func() {
		// COM state belongs to the thread. The goroutine never unlocks, so the
		// runtime retires the thread with it and nothing initialised here is
		// ever seen by other code.
		runtime.LockOSThread()
		e, k := ruleExists(name)
		ch <- answer{e, k}
	}()
	a := <-ch
	return a.exists, a.known
}

func ruleExists(name string) (exists, known bool) {
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		var oe *ole.OleError
		if !errors.As(err, &oe) || oe.Code() != sFalse {
			return false, false
		}
	}
	defer ole.CoUninitialize()

	unk, err := oleutil.CreateObject("HNetCfg.FwPolicy2")
	if err != nil {
		return false, false
	}
	defer unk.Release()
	policy, err := unk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return false, false
	}
	defer policy.Release()
	rulesV, err := oleutil.GetProperty(policy, "Rules")
	if err != nil {
		return false, false
	}
	defer rulesV.Clear() //nolint:errcheck
	rules := rulesV.ToIDispatch()
	if rules == nil {
		return false, false
	}
	item, err := oleutil.CallMethod(rules, "Item", name)
	if err == nil {
		item.Clear() //nolint:errcheck
		return true, true
	}
	if notFound(err) {
		return false, true
	}
	return false, false
}

// notFound reads "no such rule" out of an Invoke failure. Through IDispatch the
// method's own HRESULT usually arrives wrapped — DISP_E_EXCEPTION, with the real
// code in the exception info — and sometimes as it is; both are taken.
func notFound(err error) bool {
	var oe *ole.OleError
	if !errors.As(err, &oe) {
		return false
	}
	if uint32(oe.Code()) == hrNotFound {
		return true
	}
	if ei, ok := oe.SubError().(ole.EXCEPINFO); ok && ei.SCODE() == hrNotFound {
		return true
	}
	return false
}
