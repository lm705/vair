//go:build !linux

package main

import "errors"

var errLinuxOnly = errors.New("vair-helper-install runs on Linux only")

// install and updateDropIn refuse everywhere but Linux; the file exists so
// `go build ./...` works on the development machine, where a package with no
// buildable files is a hard error rather than a skip.
func install(bool) error { return errLinuxOnly }

func updateDropIn() error { return errLinuxOnly }
