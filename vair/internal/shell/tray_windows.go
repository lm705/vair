//go:build windows

package shell

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// TrayHostAvailable is unconditionally true on Windows: the notification area
// is part of the shell, not an optional component, and Shell_NotifyIcon has
// nowhere to fail that would leave the app unreachable.
func TrayHostAvailable(bool) bool { return true }

// menuMnemonic marks, in a menu item's text, the character after it as the
// item's key.
const menuMnemonic = "&"

// taskbarCreated is what Explorer tells every window once its taskbar is up: at
// sign-in, and again after a crash, when the icons on it have to be added anew.
var taskbarCreated = registerTaskbarCreated()

func registerTaskbarCreated() uint32 {
	user32 := windows.NewLazySystemDLL("user32.dll")
	name, _ := windows.UTF16PtrFromString("TaskbarCreated")
	msg, _, _ := user32.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(name)))
	// A copy running as administrator is not sent messages by ordinary programs,
	// Explorer among them, unless it says it takes them: its icon went with the
	// taskbar and never came back.
	const add = 1                                              // MSGFLT_ADD
	user32.NewProc("ChangeWindowMessageFilter").Call(msg, add) //nolint:errcheck
	return uint32(msg)
}

// OnWindowMessage looks at a message on its way to a window. Wails puts the
// icon back by itself, with the tooltip it was created with: a state long past.
func OnWindowMessage(msg uint32) {
	if msg == taskbarCreated && msg != 0 {
		trayLost.Store(true)
		RefreshTrayMenu()
	}
}
