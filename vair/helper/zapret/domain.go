package zapret

import (
	"fmt"
	"strings"

	"vair/helper/api"
)

// The user's own domain list is the one part of a dpi_start the app does not
// get from a signed bundle, so it is the untrusted input the helper writes to a
// file winws2 reads. A host name is all that belongs there — no path, no port,
// no scheme, no wildcard but a leading "*." — and this is where that is made
// true rather than assumed. The helper writes the cleaned list itself; it never
// takes a list file from the app.

// CleanDomains validates and normalises the user's domains: lowercased,
// de-duplicated, order preserved. It returns an error naming the first bad one,
// so the app can show the user which entry to fix, and enforces the count cap
// before anything else so a huge list is refused cheaply.
func CleanDomains(in []string) ([]string, error) {
	if len(in) > api.MaxDPIDomains {
		return nil, fmt.Errorf("%d domains is over the %d limit", len(in), api.MaxDPIDomains)
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, d := range in {
		c, err := CleanDomain(d)
		if err != nil {
			return nil, err
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out, nil
}

// CleanDomain validates one host name and returns it lowercased, as the engine's
// hostlist wants it: the bare name. A single leading "*." is accepted and
// dropped — people write "*.example.com" to mean the site and its subdomains,
// which is what a plain line already means to the engine, while a line that
// keeps the "*." matches nothing at all (the hostlist has no wildcards). The
// rest must be a plain name, the kind that could carry an SNI.
func CleanDomain(d string) (string, error) {
	d = strings.ToLower(strings.TrimSpace(d))
	if d == "" {
		return "", fmt.Errorf("an empty domain")
	}
	// A single leading "*." is the only wildcard; the body is what is left, and
	// any "*" still in it (a bare "*", "*foo", "a.*.b") is illegal.
	body := d
	if strings.HasPrefix(d, "*.") {
		body = d[2:]
	}
	if body == "" || strings.ContainsRune(body, '*') {
		return "", fmt.Errorf("%q: only a leading \"*.\" wildcard is allowed", clip(d))
	}
	if len(body) > 253 {
		return "", fmt.Errorf("a domain is longer than 253 characters")
	}
	// A scheme, a path, a port, user info or spaces mean this is not a bare host.
	if strings.ContainsAny(body, "/\\:@ \t?#") {
		return "", fmt.Errorf("%q is not a bare host name (no scheme, port or path)", clip(d))
	}
	labels := strings.Split(body, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%q is not a domain name", clip(d))
	}
	for _, l := range labels {
		if l == "" {
			return "", fmt.Errorf("%q has an empty label", clip(d))
		}
		if len(l) > 63 {
			return "", fmt.Errorf("%q has a label over 63 characters", clip(d))
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("%q has a label starting or ending with a hyphen", clip(d))
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return "", fmt.Errorf("%q has a character not allowed in a host name — IDNs must be punycode", clip(d))
			}
		}
	}
	return body, nil
}

// CheckServiceIDs validates the ids of the bundle-defined sets a dpi_start
// names, against the staged manifest: every id must be one the manifest
// defines, and there is a cap on how many. The ids themselves are already the
// narrow idRE shape, so this only has to resolve them.
func CheckServiceIDs(ids []string, resolve func(string) bool) error {
	if len(ids) > api.MaxDPIServices {
		return fmt.Errorf("%d services is over the %d limit", len(ids), api.MaxDPIServices)
	}
	for _, id := range ids {
		if !idRE.MatchString(id) {
			return fmt.Errorf("service id %q is not acceptable", clip(id))
		}
		if !resolve(id) {
			return fmt.Errorf("the staged bundle has no service %q", clip(id))
		}
	}
	return nil
}
