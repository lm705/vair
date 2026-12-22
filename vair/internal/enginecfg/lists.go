package enginecfg

import (
	"os"
	"path/filepath"
	"strings"
)

// parseDomainListFile reads a plain domain list: a suffix per line, or the hosts
// format ("0.0.0.0 ads.example  # ads"), whose names all count. A line that
// starts with "#" or "!" is a comment, and so is what follows " #"; a leading
// "*." is dropped. Capped to keep the generated config sane. Empty when the file
// is missing/empty.
func parseDomainListFile(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil
	}
	var out []string
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		names := strings.Fields(line)
		for i, f := range names {
			if strings.HasPrefix(f, "#") || i == 0 && strings.HasPrefix(f, "!") {
				names = names[:i]
				break
			}
		}
		if len(names) > 1 && isIPOrCIDR(names[0]) {
			names = names[1:]
		}
		for _, d := range names {
			if d = strings.TrimPrefix(d, "*."); d != "" {
				out = append(out, d)
			}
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
