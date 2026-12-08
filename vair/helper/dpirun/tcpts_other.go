//go:build !linux && !windows

package dpirun

import "errors"

func tcpTimestampsOn() (bool, error) { return false, errors.New("not supported on this system") }

func setTCPTimestamps(bool) error { return errors.New("not supported on this system") }
