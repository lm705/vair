//go:build !windows && !linux

package report

import (
	"os"

	"vair/helper/api"
	"vair/internal/osutil"
)

func Dir() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return osutil.DataDir()
}

func reportOS() string { return "" }

func reportNetwork(Snapshot) string { return reportInterfaces() }

func reportService() (*api.Diagnostics, string)                                  { return nil, "not on this system" }
func reportEvents() string                                                       { return "" }
func reportHelperLog(*api.Diagnostics, string) string                            { return "" }
func reportFiltering(*api.Diagnostics, string, *api.WFPInventory, string) string { return "" }
func reportLocalWFP(*api.Diagnostics) (*api.WFPInventory, string)                { return nil, "" }
func reportSystem(Snapshot) string                                               { return "" }
func reportExtraEngineDirs() []string                                            { return nil }
