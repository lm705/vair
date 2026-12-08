package core

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// reportDir is the desktop — where the shell puts it, OneDrive or not — or the
// home folder.
func reportDir() string {
	if d, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0); err == nil && d != "" {
		return d
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, "Desktop")
	}
	return DataDir()
}

// reportOS names the Windows: edition, version and build.
func reportOS() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "Windows"
	}
	defer k.Close()
	name, _, _ := k.GetStringValue("ProductName")
	disp, _, _ := k.GetStringValue("DisplayVersion")
	build, _, _ := k.GetStringValue("CurrentBuild")
	ubr, _, _ := k.GetIntegerValue("UBR")
	return fmt.Sprintf("%s %s, build %s.%d", name, disp, build, ubr)
}

// reportBuild says how this copy runs.
func reportBuild() string {
	kind := "portable"
	if installedBySetupHere() {
		kind = "installed"
	}
	if testerBuild {
		kind += ", test build"
	}
	return kind
}

// reportHelperState is the service as the settings show it.
func reportHelperState() string { return helperServiceState() }
