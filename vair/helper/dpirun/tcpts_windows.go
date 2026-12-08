//go:build windows

package dpirun

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// tcpTimestampsOn reads the TCP stack's timestamp setting. netsh keeps it in
// Tcp1323Opts, bit 1 (bit 0 is window scaling), so the registry answers at
// once and in no particular language — netsh's own report is translated, and
// Get-NetTCPSetting costs a PowerShell start. No value means the default:
// timestamps off.
func tcpTimestampsOn() (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return false, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("Tcp1323Opts")
	if err == registry.ErrNotExist {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return v&2 != 0, nil
}

// setTCPTimestamps turns the setting on or off with netsh, which applies it to
// the running stack (new connections) and records it, leaving window scaling
// as it was.
func setTCPTimestamps(on bool) error {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	state := "disabled"
	if on {
		state = "enabled"
	}
	cmd := exec.Command(filepath.Join(sys, "netsh.exe"), "interface", "tcp", "set", "global", "timestamps="+state)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if got, err := tcpTimestampsOn(); err == nil && got != on {
		return fmt.Errorf("netsh reported success, but the setting is still %v", got)
	}
	return nil
}
