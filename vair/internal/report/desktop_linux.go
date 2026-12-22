package report

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"vair/helper/api"

	"vair/internal/osutil"
	"vair/internal/tunclient"
)

// Dir is the desktop as xdg-user-dir names it, else ~/Desktop when it
// exists, else the home folder.
func Dir() string {
	if out, err := exec.Command("xdg-user-dir", "DESKTOP").Output(); err == nil {
		if d := strings.TrimSpace(string(out)); d != "" {
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				return d
			}
		}
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return osutil.DataDir()
	}
	if st, err := os.Stat(filepath.Join(h, "Desktop")); err == nil && st.IsDir() {
		return filepath.Join(h, "Desktop")
	}
	return h
}

// reportOS is the distribution's own name for itself.
func reportOS() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return "Linux"
}

// reportServiceAbsent says why there is no helper to ask, "" if there is one.
func reportServiceAbsent() string {
	if !tunclient.Installed() {
		return "is not installed"
	}
	return ""
}

// reportLocalWFP: Linux has no filtering platform to read from here.
func reportLocalWFP(*api.Diagnostics) (*api.WFPInventory, string) { return nil, "" }
