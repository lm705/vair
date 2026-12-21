package main

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"vair/helper/api"
)

// helperLog is the end of this run's log: the helper writes to the journal,
// which the app's user may not be allowed to read.
var helperLog = &logRing{}

// logUID is where the log names an account: peerDescription's uid.
var logUID = regexp.MustCompile(`\buid=(\d+)`)

func logUIDsIn(line string) []string {
	var out []string
	for _, m := range logUID.FindAllStringSubmatch(line, -1) {
		out = append(out, m[1])
	}
	return out
}

// nftChainsLines bounds the nftables part of a report.
const nftChainsLines = 300

// diagnostics is the helper's part of a report, for the caller s.
func (srv *server) diagnostics(s *session) *api.Diagnostics {
	d := &api.Diagnostics{}
	d.Log, d.LogLeftOut = diagLog(helperLog.snapshot(), logUIDsIn, s.uid, nil)
	if s.uid == "" {
		d.Log, d.LogLeftOut = nil, 0
		d.LogError = "the caller's account is unknown"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "list", "chains").CombinedOutput()
	if err != nil {
		d.FilterError = strings.TrimSpace("nft list chains: " + err.Error() + " " + firstLine(string(out)))
		return d
	}
	for _, ln := range strings.Split(string(out), "\n") {
		if ln = strings.TrimRight(ln, " \t\r"); strings.TrimSpace(ln) == "" {
			continue
		}
		if len(d.Nftables) == nftChainsLines {
			d.Nftables = append(d.Nftables, "…")
			break
		}
		d.Nftables = append(d.Nftables, ln)
	}
	return d
}
