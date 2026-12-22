package sysproxy

import (
	"errors"
	"maps"
	"os"
	"testing"
	"unsafe"

	"vair/internal/osutil"
)

// Remote Access tells the versions of its structures apart by their size.
func TestRASStructuresMatchTheHeaders(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("the sizes below are the 64-bit ones")
	}
	if n := unsafe.Sizeof(rasEntryName{}); n != 1048 {
		t.Errorf("RASENTRYNAMEW is %d bytes, want 1048", n)
	}
	if n := unsafe.Sizeof(rasConn{}); n != 1388 {
		t.Errorf("RASCONNW is %d bytes, want 1388", n)
	}
	if procRasEnumEntries.Find() != nil {
		t.Skip("no Remote Access here")
	}
	// The sizes it does not know are refused with an error of their own.
	const errorInvalidSize = 632
	var bytes, n uint32
	e, c := rasEntryName{size: 1048}, rasConn{size: 1388}
	bytes = 1048
	if r, _, _ := procRasEnumEntries.Call(0, 0, uintptr(unsafe.Pointer(&e)), uintptr(unsafe.Pointer(&bytes)), uintptr(unsafe.Pointer(&n))); r == errorInvalidSize {
		t.Error("RASENTRYNAMEW is refused")
	}
	bytes = 1388
	if r, _, _ := procRasEnumConnections.Call(uintptr(unsafe.Pointer(&c)), uintptr(unsafe.Pointer(&bytes)), uintptr(unsafe.Pointer(&n))); r == errorInvalidSize {
		t.Error("RASCONNW is refused")
	}
}

// Every dial-up, PPPoE and VPN connection of the machine gets the setting and
// gets its own back. Changes them: VAIR_TEST_SYSPROXY=1, on a test machine with
// at least one.
func TestEveryConnectionGetsTheProxy(t *testing.T) {
	if os.Getenv("VAIR_TEST_SYSPROXY") != "1" {
		t.Skip("changes the desktop's proxy setting; VAIR_TEST_SYSPROXY=1 runs it")
	}
	names := rasEntries()
	if len(names) == 0 {
		t.Skip("no such connections here")
	}
	old := osutil.SetAppRootForTest(t.TempDir())
	defer osutil.SetAppRootForTest(old)
	oldActive := rasActive
	defer func() { rasActive = oldActive }()

	// One of its own, to see it come back.
	theirs := perConnSettings{flags: proxyTypeDirect | proxyTypeProxy, server: "proxy.corp.example:3128", bypass: "*.corp.example"}
	first, err := queryPerConn(names[0])
	if err != nil {
		t.Fatal(err)
	}
	own, err := queryPerConn(lan)
	if err != nil {
		t.Fatal(err)
	}
	// The LAN's last, for the three registry values to be its own.
	put := func(s perConnSettings) {
		if err := errors.Join(setPerConn(names[0], s), setPerConn(lan, own)); err != nil {
			t.Fatal(err)
		}
	}
	put(theirs)
	defer put(first)
	before := current().read()
	if err := Set(18080, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if s, err := queryPerConn(name); err != nil || !s.at("127.0.0.1:18080") {
			t.Errorf("%q: %+v, %v", name, s, err)
		}
	}
	// The one that is up decides.
	rasActive = func() []string { return names[:1] }
	if ok, err := PointsAt(18080); !ok || err != nil {
		t.Errorf("PointsAt = %v, %v", ok, err)
	}
	if err := setPerConn(names[0], theirs); err != nil {
		t.Fatal(err)
	}
	if ok, _ := PointsAt(18080); ok {
		t.Error("the connection that is up goes elsewhere, and it is not seen")
	}
	if err := Unset(); err != nil {
		t.Fatal(err)
	}
	if after := current().read(); !maps.Equal(before, after) {
		t.Errorf("before %v\nafter  %v", before, after)
	}
}
