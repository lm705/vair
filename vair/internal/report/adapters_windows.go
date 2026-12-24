package report

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"vair/internal/netprobe"
)

// Tunnel adapters, the ones left behind included. Windows keeps a Wintun
// adapter registered after the engine that made it is gone; GetAdaptersAddresses
// (network.txt's list) shows only those present now, while the device manager
// keeps the rest as hidden devices. Dozens of them slow every adapter change
// down, and an old one can come back holding routes. Read from the device
// list (SetupAPI), with the driver's version from each device's driver key.

// guidDevClassNet is GUID_DEVCLASS_NET.
var guidDevClassNet = windows.GUID{Data1: 0x4d36e972, Data2: 0xe325, Data3: 0x11ce, Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}

// reportTunnelKinds: a hardware id or a description that makes an adapter a
// VPN's virtual one, and what to call it.
var reportTunnelKinds = []struct{ match, kind string }{
	{"wintun", "Wintun"}, {"wireguard", "WireGuard"}, {"ovpn-dco", "OpenVPN DCO"},
	{"tap0901", "TAP"}, {"tap0801", "TAP"}, {"tapoas", "TAP"}, {"tap-windows", "TAP"},
	{"radminvpn", "Radmin VPN"}, {"zerotier", "ZeroTier"}, {"tailscale", "Tailscale"},
}

type tunnelAdapter struct {
	name, kind, driver string
	present            bool
	problem            uint32 // the device's problem code: 22 is disabled
}

func reportTunnelAdapters() ([]tunnelAdapter, error) {
	present, err := presentNetDevices()
	if err != nil {
		return nil, err
	}
	set, err := windows.SetupDiGetClassDevsEx(&guidDevClassNet, "", 0, 0, 0, "")
	if err != nil {
		return nil, err
	}
	defer set.Close()
	var out []tunnelAdapter
	for i := 0; ; i++ {
		dev, err := set.EnumDeviceInfo(i)
		if err != nil {
			if err == windows.ERROR_NO_MORE_ITEMS {
				break
			}
			continue
		}
		var ids []string
		if v, err := set.DeviceRegistryProperty(dev, windows.SPDRP_HARDWAREID); err == nil {
			if s, ok := v.([]string); ok {
				ids = s
			}
		}
		desc := ""
		if v, err := set.DeviceRegistryProperty(dev, windows.SPDRP_DEVICEDESC); err == nil {
			desc, _ = v.(string)
		}
		hay := strings.ToLower(strings.Join(append(ids, desc), " "))
		kind := ""
		for _, k := range reportTunnelKinds {
			if strings.Contains(hay, k.match) {
				kind = k.kind
				break
			}
		}
		if kind == "" {
			continue
		}
		a := tunnelAdapter{kind: kind}
		if id, err := set.DeviceInstanceID(dev); err == nil {
			a.present = present[strings.ToUpper(id)]
		}
		if a.present {
			var st uint32
			if windows.CM_Get_DevNode_Status(&st, &a.problem, dev.DevInst, 0) != nil {
				a.problem = 0
			}
		}
		if h, err := set.OpenDevRegKey(dev, windows.DICS_FLAG_GLOBAL, 0, windows.DIREG_DRV, windows.KEY_READ); err == nil {
			k := registry.Key(h)
			ver, _, _ := k.GetStringValue("DriverVersion")
			prov, _, _ := k.GetStringValue("ProviderName")
			if ver != "" {
				// "v": a four-part version reads as an IPv4 address to the
				// masker otherwise.
				ver = "v" + ver
			}
			a.driver = strings.TrimSpace(prov + " " + ver)
			if id, _, err := k.GetStringValue("NetCfgInstanceId"); err == nil {
				a.name = adapterConnectionName(id)
			}
			k.Close()
		}
		if a.name == "" {
			a.name = "(" + desc + ")"
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].present != out[j].present {
			return out[i].present
		}
		return out[i].name < out[j].name
	})
	return out, nil
}

// reportLeftShown is how many left-behind adapters are named.
const reportLeftShown = 8

// deviceProblems are the device problem codes (cfg.h CM_PROB_*) seen on
// tunnel adapters.
var deviceProblems = map[uint32]string{
	10: "cannot start", 22: "turned off", 28: "no driver", 31: "not working", 43: "stopped by Windows",
	45: "not connected", 56: "not set up",
}

// presentNetDevices are the instance ids of the network devices present now,
// as Device Manager tells them from the hidden ones (DIGCF_PRESENT).
func presentNetDevices() (map[string]bool, error) {
	set, err := windows.SetupDiGetClassDevsEx(&guidDevClassNet, "", 0, windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		return nil, err
	}
	defer set.Close()
	out := map[string]bool{}
	for i := 0; ; i++ {
		dev, err := set.EnumDeviceInfo(i)
		if err != nil {
			if err == windows.ERROR_NO_MORE_ITEMS {
				return out, nil
			}
			continue
		}
		if id, err := set.DeviceInstanceID(dev); err == nil {
			out[strings.ToUpper(id)] = true
		}
	}
}

// adapterConnectionName is the name an adapter goes by in Windows ("vair-3",
// "Ethernet"), from its instance id.
func adapterConnectionName(instanceID string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\`+instanceID+`\Connection`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	n, _, _ := k.GetStringValue("Name")
	return n
}

// reportTunnelAdaptersText is network.txt's section.
func reportTunnelAdaptersText() string {
	var b strings.Builder
	b.WriteString("\n── VPN adapters, the ones left behind included ──\n")
	ads, err := reportTunnelAdapters()
	if err != nil {
		return b.String() + "  not readable: " + netprobe.Short(err.Error()) + "\n"
	}
	if len(ads) == 0 {
		return b.String() + "  none\n"
	}
	left, vairLeft, stuck, shownLeft := 0, 0, 0, 0
	for _, a := range ads {
		state := "present"
		if a.present && a.problem != 0 {
			stuck++
			state = fmt.Sprintf("problem %d", a.problem)
			if what := deviceProblems[a.problem]; what != "" {
				state = what + fmt.Sprintf(" (problem %d)", a.problem)
			}
		}
		if !a.present {
			state = "left behind"
			left++
			if strings.HasPrefix(strings.ToLower(a.name), "vair-") {
				vairLeft++
			}
			// A machine that has connected for months can have hundreds:
			// the count says it, a few names show whose they are.
			if shownLeft == reportLeftShown {
				continue
			}
			shownLeft++
		}
		fmt.Fprintf(&b, "  %-32s %-12s %-28s driver %s\n", a.name, a.kind, state, orDash(a.driver))
	}
	if left > shownLeft {
		fmt.Fprintf(&b, "  … and %d more left behind\n", left-shownLeft)
	}
	if left > 0 {
		fmt.Fprintf(&b, "  %d left behind, %d of them Vair's (hidden devices: Device Manager → View → Show hidden devices).\n", left, vairLeft)
	}
	if stuck > 0 {
		fmt.Fprintf(&b, "  %d present with a problem: an adapter whose program is gone stays \"not set up\" (56).\n", stuck)
	}
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
