package wfp

import (
	"runtime"
	"slices"
	"sort"
	"unsafe"

	"golang.org/x/sys/windows"

	"vair/helper/api"
)

// Inventory: who has put what into the filtering platform, for the
// diagnostics report. Another VPN's kill-switch left standing, an antivirus
// that sends every connection through itself, a DPI tool's driver — each of
// them lives here, and none of them shows in Windows Firewall's rules. Only
// names and counts are read; the filters' conditions (addresses, programs)
// are not.

var (
	procFwpmProviderCreateEnumHandle0  = modFwpuclnt.NewProc("FwpmProviderCreateEnumHandle0")
	procFwpmProviderEnum0              = modFwpuclnt.NewProc("FwpmProviderEnum0")
	procFwpmProviderDestroyEnumHandle0 = modFwpuclnt.NewProc("FwpmProviderDestroyEnumHandle0")
	procFwpmSubLayerCreateEnumHandle0  = modFwpuclnt.NewProc("FwpmSubLayerCreateEnumHandle0")
	procFwpmSubLayerEnum0              = modFwpuclnt.NewProc("FwpmSubLayerEnum0")
	procFwpmSubLayerDestroyEnumHandle0 = modFwpuclnt.NewProc("FwpmSubLayerDestroyEnumHandle0")
	procFwpmCalloutCreateEnumHandle0   = modFwpuclnt.NewProc("FwpmCalloutCreateEnumHandle0")
	procFwpmCalloutEnum0               = modFwpuclnt.NewProc("FwpmCalloutEnum0")
	procFwpmCalloutDestroyEnumHandle0  = modFwpuclnt.NewProc("FwpmCalloutDestroyEnumHandle0")
	procFwpmFilterCreateEnumHandle0    = modFwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0                = modFwpuclnt.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHandle0   = modFwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
)

// fwpmCallout0 is FWPM_CALLOUT0 (fwpmtypes.h).
type fwpmCallout0 struct {
	calloutKey      windows.GUID
	displayData     fwpmDisplayData0
	flags           uint32
	providerKey     *windows.GUID
	providerData    fwpByteBlob
	applicableLayer windows.GUID
	calloutID       uint32
}

const (
	fwpActionFlagCallout = 0x4000
	inventoryPage        = 512
	inventoryCalloutName = 6 // names kept per provider
)

var (
	// FWPM_LAYER_ALE_CONNECT_REDIRECT_V4/V6 and FWPM_LAYER_ALE_BIND_REDIRECT_V4/V6:
	// where a program takes other programs' connections for itself.
	fwpmLayerALEConnectRedirectV4 = windows.GUID{Data1: 0xc6e63c8c, Data2: 0xb784, Data3: 0x4562, Data4: [8]byte{0xaa, 0x7d, 0x0a, 0x67, 0xcf, 0xca, 0xf9, 0xa3}}
	fwpmLayerALEConnectRedirectV6 = windows.GUID{Data1: 0x587e54a7, Data2: 0x8046, Data3: 0x42ba, Data4: [8]byte{0xa0, 0xaa, 0xb7, 0x16, 0x25, 0x0f, 0xc7, 0xfd}}
	fwpmLayerALEBindRedirectV4    = windows.GUID{Data1: 0x66978cad, Data2: 0xc704, Data3: 0x42ac, Data4: [8]byte{0x86, 0xac, 0x7c, 0x1a, 0x23, 0x1b, 0xd2, 0x53}}
	fwpmLayerALEBindRedirectV6    = windows.GUID{Data1: 0xbef02c9c, Data2: 0x606b, Data3: 0x4536, Data4: [8]byte{0x8c, 0x26, 0x1c, 0x2f, 0xc7, 0xb2, 0xe4, 0xdb}}
)

// enumAll runs one Fwpm*Enum0 family to the end, handing each entry to each.
// The entries are the system's memory and are freed after each page: each
// must copy what it keeps.
func (e wfpEngine) enumAll(op string, create, enum, destroy *windows.LazyProc, each func(unsafe.Pointer)) error {
	var h windows.Handle
	if err := wfpCall(op+"CreateEnumHandle0", create, uintptr(e), 0, uintptr(unsafe.Pointer(&h))); err != nil {
		return err
	}
	defer destroy.Call(uintptr(e), uintptr(h)) //nolint:errcheck
	for {
		var entries *unsafe.Pointer
		var n uint32
		if err := wfpCall(op+"Enum0", enum, uintptr(e), uintptr(h), inventoryPage,
			uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&n))); err != nil {
			return err
		}
		if entries != nil {
			for _, p := range unsafe.Slice(entries, n) {
				each(p)
			}
			procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&entries))) //nolint:errcheck
		}
		if n < inventoryPage {
			return nil
		}
	}
}

func displayName(d fwpmDisplayData0) string {
	if d.name == nil {
		return ""
	}
	return windows.UTF16PtrToString(d.name)
}

// Inventory reads the providers, the sublayers with what their filters do,
// and the callouts. It needs the rights of the service (or an elevated
// administrator).
func Inventory() (*api.WFPInventory, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	e, err := wfpOpen()
	if err != nil {
		return nil, err
	}
	defer e.close()

	provs := map[windows.GUID]*api.WFPProvider{}
	var order []windows.GUID
	err = e.enumAll("FwpmProvider", procFwpmProviderCreateEnumHandle0, procFwpmProviderEnum0, procFwpmProviderDestroyEnumHandle0,
		func(p unsafe.Pointer) {
			pr := (*fwpmProvider0)(p)
			v := &api.WFPProvider{Name: displayName(pr.displayData), Persistent: pr.flags&fwpmProviderFlagPersistent != 0}
			if pr.serviceName != nil {
				v.Service = windows.UTF16PtrToString(pr.serviceName)
			}
			provs[pr.providerKey] = v
			order = append(order, pr.providerKey)
		})
	if err != nil {
		return nil, err
	}
	provName := func(k *windows.GUID) string {
		if k == nil {
			return ""
		}
		if p := provs[*k]; p != nil {
			return p.Name
		}
		return "(unregistered provider)"
	}

	subs := map[windows.GUID]*api.WFPSublayer{}
	err = e.enumAll("FwpmSubLayer", procFwpmSubLayerCreateEnumHandle0, procFwpmSubLayerEnum0, procFwpmSubLayerDestroyEnumHandle0,
		func(p unsafe.Pointer) {
			sl := (*fwpmSublayer0)(p)
			subs[sl.subLayerKey] = &api.WFPSublayer{Name: displayName(sl.displayData), Provider: provName(sl.providerKey), Weight: sl.weight}
		})
	if err != nil {
		return nil, err
	}

	err = e.enumAll("FwpmFilter", procFwpmFilterCreateEnumHandle0, procFwpmFilterEnum0, procFwpmFilterDestroyEnumHandle0,
		func(p unsafe.Pointer) {
			f := (*fwpmFilter0)(p)
			if f.providerKey != nil {
				if pr := provs[*f.providerKey]; pr != nil {
					pr.Filters++
				}
			}
			sl := subs[f.subLayerKey]
			if sl == nil {
				sl = &api.WFPSublayer{Name: "(unregistered sublayer)"}
				subs[f.subLayerKey] = sl
			}
			sl.Filters++
			block := f.action.kind == fwpActionBlock
			switch f.layerKey {
			case fwpmLayerALEAuthConnectV4, fwpmLayerALEAuthConnectV6:
				if block {
					sl.BlocksOut++
				}
			case fwpmLayerALEAuthRecvAcceptV4, fwpmLayerALEAuthRecvAcceptV6:
				if block {
					sl.BlocksIn++
				}
			case fwpmLayerALEConnectRedirectV4, fwpmLayerALEConnectRedirectV6, fwpmLayerALEBindRedirectV4, fwpmLayerALEBindRedirectV6:
				sl.Redirects++
			}
			if f.action.kind&fwpActionFlagCallout != 0 {
				sl.Callouts++
			}
		})
	if err != nil {
		return nil, err
	}

	callouts := map[string]*api.WFPCallouts{}
	err = e.enumAll("FwpmCallout", procFwpmCalloutCreateEnumHandle0, procFwpmCalloutEnum0, procFwpmCalloutDestroyEnumHandle0,
		func(p unsafe.Pointer) {
			c := (*fwpmCallout0)(p)
			name := provName(c.providerKey)
			g := callouts[name]
			if g == nil {
				g = &api.WFPCallouts{Provider: name}
				callouts[name] = g
			}
			g.Count++
			if n := displayName(c.displayData); n != "" && len(g.Names) < inventoryCalloutName && !slices.Contains(g.Names, n) {
				g.Names = append(g.Names, n)
			}
		})
	if err != nil {
		return nil, err
	}

	inv := &api.WFPInventory{}
	for _, k := range order {
		inv.Providers = append(inv.Providers, *provs[k])
	}
	sort.SliceStable(inv.Providers, func(i, j int) bool { return inv.Providers[i].Filters > inv.Providers[j].Filters })
	for _, sl := range subs {
		if sl.Filters > 0 {
			inv.Sublayers = append(inv.Sublayers, *sl)
		}
	}
	sort.Slice(inv.Sublayers, func(i, j int) bool {
		a, b := inv.Sublayers[i], inv.Sublayers[j]
		if a.Weight != b.Weight {
			return a.Weight > b.Weight
		}
		return a.Name < b.Name
	})
	for _, g := range callouts {
		inv.Callouts = append(inv.Callouts, *g)
	}
	sort.Slice(inv.Callouts, func(i, j int) bool { return inv.Callouts[i].Provider < inv.Callouts[j].Provider })
	return inv, nil
}
