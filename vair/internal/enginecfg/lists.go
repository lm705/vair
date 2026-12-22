package enginecfg

import (
	"os"
	"path/filepath"
	"strings"
)

// parseDomainListFile reads a plain domain list (one suffix per line; #/!
// comments and a leading "0.0.0.0"/"*." ignored). Capped to keep the generated
// config sane. Empty when the file is missing/empty.
func parseDomainListFile(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		fields := strings.Fields(line) // handles "0.0.0.0 domain" hosts format
		d := strings.TrimPrefix(fields[len(fields)-1], "*.")
		if d != "" {
			out = append(out, d)
		}
		if len(out) >= 200000 {
			break
		}
	}
	return out
}

// ruleSetPath is where a rule set or a list of a mode is.
func (s *Session) ruleSetPath(file string) string { return filepath.Join(s.RuleSetDir, file) }

// hasRuleSet reports whether that file is there. Every rule that names a set is
// written only when it is: a rule set without its file stops sing-box.
func (s *Session) hasRuleSet(file string) bool {
	_, err := os.Stat(s.ruleSetPath(file))
	return err == nil
}

// listDomains reads and merges the "through VPN (URL)" lists.
func (s *Session) listDomains() []string {
	var out []string
	for _, f := range s.ListFiles {
		out = append(out, parseDomainListFile(f)...)
	}
	return out
}

// gfwDomains reads the blocked-in-China (GFW) domain list ("only_blocked_cn"
// mode).
func (s *Session) gfwDomains() []string { return parseDomainListFile(s.ruleSetPath("gfw.txt")) }
