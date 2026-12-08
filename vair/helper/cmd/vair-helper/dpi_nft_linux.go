//go:build linux

package main

import (
	"fmt"
	"os/exec"
)

// installDPINft puts the DPI table up, replacing whatever was there in one nft
// transaction — the same add-then-delete-then-define idiom the kill-switch uses,
// so there is no instant with a half-built table. applyNft is shared with the
// kill-switch (killswitch_linux.go).
func installDPINft(script string) error {
	return applyNft(fmt.Sprintf("add table inet %s\ndelete table inet %s\n", dpiNftTable, dpiNftTable) + script)
}

// removeDPINft takes the DPI table down. Never a full ruleset flush — this
// machine's other tables, the kill-switch among them, are not ours to clear.
func removeDPINft() {
	exec.Command("nft", "delete", "table", "inet", dpiNftTable).Run() //nolint:errcheck
}
