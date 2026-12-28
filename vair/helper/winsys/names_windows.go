package winsys

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Name lookups between two tunnels.
//
// Windows decides which servers to ask about a name when it is asked, and keeps
// to them for all of its twelve seconds of trying. A name asked between the end
// of one tunnel's adapter and the start of the next one's gets the servers of the
// physical adapter alone, where the kill-switch lets no question out: it is
// never answered, and every program that asks the same name meanwhile waits for
// that end with it. A rule of the Name Resolution Policy Table names the server
// itself, whichever adapters there are: such a question goes to the tunnel's own
// DNS server, unanswered while there is no tunnel, and one of its repeats meets
// the new one.
//
// The rule stands only between the two and only under the block (a moment ahead of
// it at the first of them), so it gives no question a way out. With it and no
// tunnel Windows finds no name at all, so it is for the service alone, which
// Windows starts again when it dies and which then takes it away (ForgetNames).
// And it is a volatile key: gone when Windows shuts down.

// The local table; variables for the tests.
var (
	namesRoot  = registry.LOCAL_MACHINE
	namesTable = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
)

const namesRule = `{8c0f5a4e-3b1d-4d0a-9a57-5e0c7f2b6d19}`

// everyName is the namespace of a rule for all names.
const everyName = "."

var names struct {
	sync.Mutex
	held bool
	made bool // the table was not there before the rule
	gen  int  // so that a release that was put off knows it is out of date
}

// HoldNames sends the system's name lookups to server, a tunnel's DNS server,
// until ReleaseNames. Where another program has a rule for every name, that one
// stays the only one.
func HoldNames(server string) error {
	names.Lock()
	defer names.Unlock()
	names.gen++
	if names.held {
		return nil
	}
	table, existed, err := registry.CreateKey(namesRoot, namesTable, registry.READ|registry.WRITE)
	if err != nil {
		return err
	}
	defer table.Close()
	if ruleForEveryName(table) {
		return errors.New("another program has its own rule for all names")
	}
	rule, err := createVolatile(table, namesRule)
	if err != nil {
		return err
	}
	defer rule.Close()
	names.held, names.made = true, !existed
	err = errors.Join(
		rule.SetDWordValue("Version", 1),
		rule.SetStringsValue("Name", []string{everyName}),
		rule.SetStringValue("GenericDNSServers", server),
		rule.SetDWordValue("ConfigOptions", 8), // the servers above, and nothing else
	)
	if err != nil {
		dropNames()
	}
	return err
}

// ReleaseNames takes the rule away, after a while when another one may be needed
// until then: the adapter is there a moment before its DNS server.
func ReleaseNames(after time.Duration) {
	names.Lock()
	defer names.Unlock()
	names.gen++
	if !names.held {
		return
	}
	if after <= 0 {
		dropNames()
		return
	}
	gen := names.gen
	time.AfterFunc(after, func() {
		names.Lock()
		defer names.Unlock()
		if names.gen == gen {
			dropNames()
		}
	})
}

// ForgetNames takes away a rule a run that ended badly left.
func ForgetNames() {
	names.Lock()
	defer names.Unlock()
	names.gen++
	dropNames()
}

func dropNames() {
	registry.DeleteKey(namesRoot, namesTable+`\`+namesRule) //nolint:errcheck // not there is as good
	if names.made {
		registry.DeleteKey(namesRoot, namesTable) //nolint:errcheck // stays when another rule has come
	}
	names.held, names.made = false, false
}

func ruleForEveryName(table registry.Key) bool {
	rules, err := table.ReadSubKeyNames(-1)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(rules, func(id string) bool {
		if strings.EqualFold(id, namesRule) {
			return false
		}
		rule, err := registry.OpenKey(table, id, registry.QUERY_VALUE)
		if err != nil {
			return false
		}
		defer rule.Close()
		of, _, err := rule.GetStringsValue("Name")
		return err == nil && slices.Contains(of, everyName)
	})
}

var procRegCreateKeyExW = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

// createVolatile makes a key that is gone when Windows shuts down.
func createVolatile(parent registry.Key, name string) (registry.Key, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	const optionVolatile = 1
	var key registry.Key
	r, _, _ := procRegCreateKeyExW.Call(uintptr(parent), uintptr(unsafe.Pointer(p)), 0, 0,
		optionVolatile, registry.SET_VALUE, 0, uintptr(unsafe.Pointer(&key)), 0)
	if r != 0 {
		return 0, windows.Errno(r)
	}
	return key, nil
}
