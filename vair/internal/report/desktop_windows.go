package report

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"vair/helper/api"
	"vair/helper/wfp"

	"vair/internal/osutil"
	"vair/internal/tunclient"
)

// Dir is the desktop — where the shell puts it, OneDrive or not — or the
// home folder.
func Dir() string {
	if d, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0); err == nil && d != "" {
		return d
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, "Desktop")
	}
	return osutil.DataDir()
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

// reportServiceAbsent says why there is no service to ask, "" if there is one.
func reportServiceAbsent() string {
	if !tunclient.Installed() {
		return "is not installed (this copy works without it)"
	}
	if pid, _ := tunclient.PID(); pid == 0 {
		return "is stopped"
	}
	return ""
}

// reportLocalWFP reads the filtering platform from this process when there is
// no service to do it: a portable copy run as administrator can.
func reportLocalWFP(d *api.Diagnostics) (*api.WFPInventory, string) {
	if d != nil {
		return nil, ""
	}
	inv, err := wfp.Inventory()
	if err != nil {
		return nil, "needs administrator rights (" + err.Error() + ")"
	}
	return inv, ""
}
