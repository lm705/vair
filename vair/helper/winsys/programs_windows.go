package winsys

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// The programs of Windows that Vair starts, each by its full path.
//
// A bare name is looked up in PATH, and a machine's PATH can hold a folder an
// ordinary user may write to, put in front of Windows' own by some other
// program's setup: a netsh.exe left there would run with the service's rights,
// or with those of a Vair started as administrator. The folders come from
// Windows, not from the SystemRoot variable, which whoever started us can set.

// SystemProgram is the full path of a program in Windows' system folder.
func SystemProgram(name string) string {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		dir = `C:\Windows\System32`
	}
	return filepath.Join(dir, name)
}

// PowerShell is the full path of Windows PowerShell.
func PowerShell() string {
	return SystemProgram(`WindowsPowerShell\v1.0\powershell.exe`)
}

// Explorer is the full path of the file manager, which is in the Windows
// folder itself.
func Explorer() string {
	dir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		dir = `C:\Windows`
	}
	return filepath.Join(dir, "explorer.exe")
}
