package winsys

import (
	"errors"
	"runtime"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// Reading Windows Firewall for a diagnostics report, through the same COM
// interface RuleExists uses: no netsh, no PowerShell, nothing changed.

// FwProfile is one firewall profile: whether it is the one in force, whether
// the firewall is on in it, and what it does with traffic no rule names.
type FwProfile struct {
	Name          string
	Current       bool
	Enabled       bool
	BlockInbound  bool
	BlockOutbound bool
}

// FwRule is a rule as a report lists it.
type FwRule struct {
	Name     string
	App      string
	Inbound  bool
	Allow    bool
	Enabled  bool
	Profiles int32
}

// fwProfiles are NET_FW_PROFILE_TYPE2's single bits.
var fwProfiles = []struct {
	bit  int32
	name string
}{{1, "domain"}, {2, "private"}, {4, "public"}}

// ProfileNames spells a profile bitmask.
func ProfileNames(mask int32) string {
	if mask&0x7 == 0x7 {
		return "all"
	}
	s := ""
	for _, p := range fwProfiles {
		if mask&p.bit != 0 {
			if s != "" {
				s += ", "
			}
			s += p.name
		}
	}
	if s == "" {
		return "none"
	}
	return s
}

// errFirewallTimeout is a firewall that did not answer in time.
var errFirewallTimeout = errors.New("the firewall did not answer")

// FirewallReport reads the profiles, and the rules match keeps — given a
// rule's name and its program, as the firewall writes them. With no match only
// the profiles are read, which takes no time.
func FirewallReport(match func(name, app string) bool) ([]FwProfile, []FwRule, error) {
	type answer struct {
		profiles []FwProfile
		rules    []FwRule
		err      error
	}
	ch := make(chan answer, 1)
	go func() {
		// COM state belongs to the thread; see RuleExists.
		runtime.LockOSThread()
		p, r, err := firewallReport(match)
		ch <- answer{p, r, err}
	}()
	select {
	case a := <-ch:
		return a.profiles, a.rules, a.err
	case <-time.After(15 * time.Second):
		return nil, nil, errFirewallTimeout
	}
}

func firewallReport(match func(name, app string) bool) ([]FwProfile, []FwRule, error) {
	policy, done, err := openFirewall()
	if err != nil {
		return nil, nil, err
	}
	defer done()
	profiles := readProfiles(policy)
	if match == nil {
		return profiles, nil, nil
	}
	rulesV, err := oleutil.GetProperty(policy, "Rules")
	if err != nil {
		return profiles, nil, err
	}
	defer rulesV.Clear() //nolint:errcheck
	rules := rulesV.ToIDispatch()
	if rules == nil {
		return profiles, nil, errors.New("the firewall gave no rules")
	}
	var out []FwRule
	err = oleutil.ForEach(rules, func(v *ole.VARIANT) error {
		defer v.Clear() //nolint:errcheck
		r := v.ToIDispatch()
		if r == nil {
			return nil
		}
		name := stringProp(r, "Name")
		app := stringProp(r, "ApplicationName")
		if !match(name, app) {
			return nil
		}
		fr := FwRule{Name: name, App: app}
		if p, err := oleutil.GetProperty(r, "Direction"); err == nil {
			fr.Inbound = variantInt32(p) == 1 // NET_FW_RULE_DIR_IN
			p.Clear()                         //nolint:errcheck
		}
		if p, err := oleutil.GetProperty(r, "Action"); err == nil {
			fr.Allow = variantInt32(p) == 1
			p.Clear() //nolint:errcheck
		}
		if p, err := oleutil.GetProperty(r, "Enabled"); err == nil {
			fr.Enabled = variantBool(p)
			p.Clear() //nolint:errcheck
		}
		if p, err := oleutil.GetProperty(r, "Profiles"); err == nil {
			fr.Profiles = variantInt32(p)
			p.Clear() //nolint:errcheck
		}
		out = append(out, fr)
		return nil
	})
	return profiles, out, err
}

// openFirewall is the firewall's COM object for the calling thread, which must
// be locked, and what to call when done with it.
func openFirewall() (*ole.IDispatch, func(), error) {
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		var oe *ole.OleError
		if !errors.As(err, &oe) || oe.Code() != sFalse {
			return nil, nil, err
		}
	}
	unk, err := oleutil.CreateObject("HNetCfg.FwPolicy2")
	if err != nil {
		ole.CoUninitialize()
		return nil, nil, err
	}
	defer unk.Release()
	policy, err := unk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		ole.CoUninitialize()
		return nil, nil, err
	}
	return policy, func() { policy.Release(); ole.CoUninitialize() }, nil
}

func readProfiles(policy *ole.IDispatch) []FwProfile {
	var profiles []FwProfile
	current := int32(0)
	if v, err := oleutil.GetProperty(policy, "CurrentProfileTypes"); err == nil {
		current = variantInt32(v)
		v.Clear() //nolint:errcheck
	}
	for _, p := range fwProfiles {
		fp := FwProfile{Name: p.name, Current: current&p.bit != 0}
		if v, err := oleutil.GetProperty(policy, "FirewallEnabled", p.bit); err == nil {
			fp.Enabled = variantBool(v)
			v.Clear() //nolint:errcheck
		}
		// NET_FW_ACTION: 0 block, 1 allow.
		if v, err := oleutil.GetProperty(policy, "DefaultInboundAction", p.bit); err == nil {
			fp.BlockInbound = variantInt32(v) == 0
			v.Clear() //nolint:errcheck
		}
		if v, err := oleutil.GetProperty(policy, "DefaultOutboundAction", p.bit); err == nil {
			fp.BlockOutbound = variantInt32(v) == 0
			v.Clear() //nolint:errcheck
		}
		profiles = append(profiles, fp)
	}
	return profiles
}

// OnlyPublicNetworks reports whether every network this computer is on counts
// as public for the firewall, and the firewall is on there: the rules for the
// web interface and the shared proxy (trusted) then let nobody in.
func OnlyPublicNetworks() bool {
	profiles, _, err := FirewallReport(nil)
	return err == nil && onlyPublic(profiles)
}

func onlyPublic(profiles []FwProfile) bool {
	public := false
	for _, p := range profiles {
		if p.Current && p.Name != "public" {
			return false
		}
		public = public || p.Current && p.Enabled
	}
	return public
}

func stringProp(d *ole.IDispatch, name string) string {
	v, err := oleutil.GetProperty(d, name)
	if err != nil {
		return ""
	}
	defer v.Clear() //nolint:errcheck
	if s, ok := v.Value().(string); ok {
		return s
	}
	return ""
}

func variantInt32(v *ole.VARIANT) int32 {
	switch x := v.Value().(type) {
	case int32:
		return x
	case int64:
		return int32(x)
	case int:
		return int32(x)
	case uint32:
		return int32(x)
	case int16:
		return int32(x)
	case uint8:
		return int32(x)
	}
	return 0
}

func variantBool(v *ole.VARIANT) bool {
	b, _ := v.Value().(bool)
	return b
}
