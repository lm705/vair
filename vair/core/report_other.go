//go:build !windows && !linux

package core

import (
	"os"

	"vair/helper/api"
)

func reportDir() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return DataDir()
}

func reportOS() string          { return "" }
func reportBuild() string       { return "" }
func reportHelperState() string { return "" }

func reportNetwork() string { return reportInterfaces() }

func reportService() (*api.Diagnostics, string)                                  { return nil, "not on this system" }
func reportEvents() string                                                       { return "" }
func reportHelperLog(*api.Diagnostics, string) string                            { return "" }
func reportFiltering(*api.Diagnostics, string, *api.WFPInventory, string) string { return "" }
func reportLocalWFP(*api.Diagnostics) (*api.WFPInventory, string)                { return nil, "" }
func reportSystem() string                                                       { return "" }
func reportExtraEngineDirs() []string                                            { return nil }
