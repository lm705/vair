package winsys

import (
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Hidden adapters.
//
// The sweeps above take the adapters Windows lists. When a tunnel ends — a
// disconnect as much as a crash — wintun's device goes with its handle and is
// no longer listed, but its record stays: a hidden device in Device Manager.
// Every connect names its adapter afresh (vair-<number>), so the records add
// up — a test machine that had connected a few thousand times had 339 — and
// each keeps its own entry in the network list and the registry. Nothing
// removed them but Device Manager's "Show hidden devices", one at a time.
//
// RemoveHidden removes them as Device Manager does (DIF_REMOVE), and only
// them: a wintun device that is not present, under a name of Vair's own shape.
// A name is the device's GUID too (the engine derives one from the other), so
// a connect that picks the name of a hidden adapter brings that very record
// back; Guard keeps the two apart.

var guidDevClassNet = windows.GUID{Data1: 0x4d36e972, Data2: 0xe325, Data3: 0x11ce,
	Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}

// hiddenName is the shape of the names Vair gives its adapters on Windows.
var hiddenName = regexp.MustCompile(`^vair-[0-9]{1,5}$`)

// Guard is what RemoveHidden holds around each removal.
type Guard struct {
	// Lock is taken around each removal; whoever starts a tunnel names its
	// adapter under the same lock.
	Lock sync.Locker
	// InUse says whether a name is the adapter of a tunnel being started or
	// running. Asked under Lock.
	InUse func(name string) bool
}

// HiddenResult is what one RemoveHidden did.
type HiddenResult struct {
	Removed, Left int
	Err           error // the last removal that failed, if one did
}

// RemoveHidden removes Vair's hidden adapters, for at most budget (0: until
// done). Left counts the ones it did not get to or could not remove; it needs
// the rights to change devices (the service has them, an elevated app too).
func RemoveHidden(g Guard, budget time.Duration) HiddenResult {
	var res HiddenResult
	present, err := presentDevices()
	if err != nil {
		res.Err = err
		return res
	}
	set, err := windows.SetupDiGetClassDevsEx(&guidDevClassNet, "", 0, 0, 0, "")
	if err != nil {
		res.Err = err
		return res
	}
	defer set.Close()
	type hidden struct {
		dev  windows.DevInfoData
		name string
	}
	var todo []hidden
	for i := 0; ; i++ {
		dev, err := set.EnumDeviceInfo(i)
		if err != nil {
			if err == windows.ERROR_NO_MORE_ITEMS {
				break
			}
			continue
		}
		id, err := set.DeviceInstanceID(dev)
		if err != nil || present[strings.ToUpper(id)] || !isWintun(set, dev) {
			continue
		}
		if name := connectionName(set, dev); hiddenName.MatchString(name) {
			todo = append(todo, hidden{*dev, name})
		}
	}
	start := time.Now()
	for i := range todo {
		if budget > 0 && time.Since(start) > budget {
			res.Left += len(todo) - i
			break
		}
		h := &todo[i]
		if g.Lock != nil {
			g.Lock.Lock()
		}
		if inUse(g, h.name) {
			if g.Lock != nil {
				g.Lock.Unlock()
			}
			continue
		}
		err := removeDevice(set, &h.dev)
		if g.Lock != nil {
			g.Lock.Unlock()
		}
		if err != nil {
			res.Left++
			res.Err = err
			continue
		}
		res.Removed++
	}
	return res
}

// inUse is the check made under the lock, just before a removal: a tunnel's
// own name, or an adapter of that name present again.
func inUse(g Guard, name string) bool {
	if g.InUse != nil && g.InUse(name) {
		return true
	}
	_, err := net.InterfaceByName(name)
	return err == nil
}

func removeDevice(set windows.DevInfo, dev *windows.DevInfoData) error {
	params := windows.RemoveDeviceParams{
		ClassInstallHeader: *windows.MakeClassInstallHeader(windows.DIF_REMOVE),
		Scope:              windows.DI_REMOVEDEVICE_GLOBAL,
	}
	if err := set.SetClassInstallParams(dev, &params.ClassInstallHeader, uint32(unsafe.Sizeof(params))); err != nil {
		return err
	}
	return set.CallClassInstaller(windows.DIF_REMOVE, dev)
}

// presentDevices are the instance ids of the network devices present now.
func presentDevices() (map[string]bool, error) {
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

// isWintun says whether the device is a wintun adapter, by its hardware id.
func isWintun(set windows.DevInfo, dev *windows.DevInfoData) bool {
	v, err := set.DeviceRegistryProperty(dev, windows.SPDRP_HARDWAREID)
	if err != nil {
		return false
	}
	ids, _ := v.([]string)
	for _, id := range ids {
		if strings.EqualFold(id, "wintun") {
			return true
		}
	}
	return false
}

// connectionName is the adapter's name as the network list shows it.
func connectionName(set windows.DevInfo, dev *windows.DevInfoData) string {
	h, err := set.OpenDevRegKey(dev, windows.DICS_FLAG_GLOBAL, 0, windows.DIREG_DRV, windows.KEY_READ)
	if err != nil {
		return ""
	}
	k := registry.Key(h)
	id, _, err := k.GetStringValue("NetCfgInstanceId")
	k.Close()
	if err != nil {
		return ""
	}
	c, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\`+id+`\Connection`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer c.Close()
	n, _, _ := c.GetStringValue("Name")
	return n
}
