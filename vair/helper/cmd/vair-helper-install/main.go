// Command vair-helper-install enables the privileged helper for one account.
//
// It is what pkexec runs, so it is the ONE moment the user is asked for a
// password — everything after it happens over the socket with no prompt. That
// is the whole design goal: install once, then never again.
//
// Run by the GUI as:
//
//	pkexec /usr/lib/vair/vair-helper-install
//	pkexec /usr/lib/vair/vair-helper-install --uninstall
//
// and by the package's own script after an update, as root:
//
//	/usr/lib/vair/vair-helper-install --update
//
// Platform-neutral shell; the work is in install_linux.go so `go build ./...`
// stays green on the development machine.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	uninstall := flag.Bool("uninstall", false, "stop and disable the helper instead of installing it")
	update := flag.Bool("update", false, "bring the settings an earlier version wrote up to date; does nothing when the helper is not installed")
	flag.Parse()

	do := func() error { return install(*uninstall) }
	if *update {
		do = updateDropIn
	}
	if err := do(); err != nil {
		fmt.Fprintf(os.Stderr, "vair-helper-install: %v\n", err)
		os.Exit(1)
	}
}
