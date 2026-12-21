package main

import (
	"regexp"
	"strings"

	"vair/helper/api"
	"vair/helper/wfp"
)

// logAccounts are where the service's log names an account: client.String()
// and the persistent block's owner.
var logAccounts = []*regexp.Regexp{
	regexp.MustCompile(`user=(.*?) session=\d`),
	regexp.MustCompile(`persistent block up for (.*?) \(tunnel`),
	regexp.MustCompile(`persistent block taken down by (.*)$`),
}

func logAccountsIn(line string) []string {
	var out []string
	for _, re := range logAccounts {
		for _, m := range re.FindAllStringSubmatch(line, -1) {
			out = append(out, m[1])
		}
	}
	return out
}

// diagnostics is the service's part of a report, for the caller s.
func (srv *server) diagnostics(s *session) *api.Diagnostics {
	d := &api.Diagnostics{}
	lines, err := readLogTail(srv.p.logPath+".1", srv.p.logPath)
	if err != nil {
		d.LogError = err.Error()
	}
	me := s.who.user
	d.Log, d.LogLeftOut = diagLog(lines, logAccountsIn, me, func(l string) string {
		if me == "" {
			return l
		}
		return strings.ReplaceAll(l, me, "‹you›")
	})
	inv, err := srv.sys.wfpInventory()
	if err != nil {
		d.FilterError = err.Error()
	}
	d.WFP = inv
	return d
}

func (realSystem) wfpInventory() (*api.WFPInventory, error) { return wfp.Inventory() }
