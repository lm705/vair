package core

import (
	"os"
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

// customBlocklistDomains reads and merges every fetched "through VPN (URL)"
// source (only the currently-configured URLs, so a removed source's stale cache
// file is ignored).
func customBlocklistDomains() []string {
	var out []string
	for _, url := range blocklistURLs() {
		out = append(out, parseDomainListFile(customBlocklistPathFor(url))...)
	}
	return out
}

// gfwDomains reads the blocked-in-China (GFW) domain list ("only_blocked_cn"
// mode) — the embedded baseline or its refreshed copy under binDir.
func gfwDomains() []string { return parseDomainListFile(ruRuleSetLocalPath("gfw.txt")) }
