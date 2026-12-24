//go:build windows

package shell

import (
	"fmt"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"

	"vair/core"
	"vair/helper/winsys"
)

// OpenPath shows a folder in the file manager, OpenURL hands a link to the
// default browser. The WebView must never navigate away from the app, so every
// outbound link goes through here.
func OpenPath(path string) { open(winsys.Explorer(), path) }

func OpenURL(url string) {
	// Web addresses only (see webLink): the handler below opens files and
	// programs just as readily as pages.
	link, ok := webLink(url)
	if !ok {
		return
	}
	// rundll32 rather than "start": no shell, so a URL containing & or ^ can't
	// be reinterpreted as command syntax.
	open(winsys.SystemProgram("rundll32.exe"), "url.dll,FileProtocolHandler", link)
}

// open starts a program with the rights of the desktop, not with Vair's: a
// portable copy runs as administrator for TUN, and the browser it opened a link
// in ran as administrator with it, and so did everything downloaded there.
func open(exe string, args ...string) {
	if windows.GetCurrentProcessToken().IsElevated() {
		err := startAsDesktop(exe, args)
		if err == nil {
			return
		}
		core.LogEvent("warning", "open: %s could not be started with ordinary rights: %v", exe, err)
	}
	if err := exec.Command(exe, args...).Start(); err != nil {
		core.LogEvent("warning", "open: %v", err)
	}
}

var (
	procGetShellWindow          = windows.NewLazySystemDLL("user32.dll").NewProc("GetShellWindow")
	procCreateProcessWithTokenW = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateProcessWithTokenW")
)

// startAsDesktop starts a program as the process that owns the desktop runs —
// Explorer, with the signed-in user's ordinary rights.
func startAsDesktop(exe string, args []string) error {
	hwnd, _, _ := procGetShellWindow.Call()
	if hwnd == 0 {
		return fmt.Errorf("no desktop")
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(windows.HWND(hwnd), &pid); err != nil {
		return err
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(proc) //nolint:errcheck
	var shell, primary windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &shell); err != nil {
		return err
	}
	defer shell.Close()
	const rights = windows.TOKEN_QUERY | windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_DUPLICATE |
		windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID
	if err := windows.DuplicateTokenEx(shell, rights, nil, windows.SecurityImpersonation, windows.TokenPrimary, &primary); err != nil {
		return err
	}
	defer primary.Close()

	exe16, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{exe}, args...)))
	if err != nil {
		return err
	}
	si := windows.StartupInfo{}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	ok, _, err := procCreateProcessWithTokenW.Call(uintptr(primary), 0,
		uintptr(unsafe.Pointer(exe16)), uintptr(unsafe.Pointer(line)), 0, 0, 0,
		uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)))
	if ok == 0 {
		return err
	}
	windows.CloseHandle(pi.Thread)  //nolint:errcheck
	windows.CloseHandle(pi.Process) //nolint:errcheck
	return nil
}
