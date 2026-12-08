//go:build !windows && !linux

package core

import "os"

func reportDir() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return DataDir()
}

func reportOS() string          { return "" }
func reportBuild() string       { return "" }
func reportHelperState() string { return "" }
