package zapret

import "strings"

// ParseHostlist reads a bundle hostlist the way the engine does and returns its
// domains, for the one other reader a list has: the app, which routes the
// selected services' sites around the VPN so the bypass has something to act
// on. A plain line is a domain (its subdomains match by themselves); a leading
// "^" pins it to the exact name, which routing treats as the same site. Empty
// lines, "#" comments, "!" exemptions and anything that is not a host name — an
// address, a subnet — are left out: the list is signed, so a line this skips is
// an entry of another kind, not an attack.
func ParseHostlist(data []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		line = strings.TrimPrefix(line, "^")
		d, err := CleanDomain(line)
		if err != nil || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}
