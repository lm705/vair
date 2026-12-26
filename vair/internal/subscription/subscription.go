// Package subscription reads the sources of configurations: a subscription or a
// list at an address, in any of the forms they come in, and what a subscription
// says of itself. It knows nothing of the program's state or settings: the
// caller gives the HTTP client, and with it the way there.
package subscription

import (
	"encoding/base64"
	"strings"

	"vair/internal/link"
)

// Logf is where the package says what it did; core points it at the log.
var Logf = func(level, format string, args ...interface{}) {}

// Text is what a source answered, or a text somebody pasted, as links, one a
// line: a list of links as it is, the same out of base64, or a document's
// (fromDocument).
func Text(text string) string { return fromDocument(decoded(text)) }

// Links are the configurations in what a source answered, a link each.
func Links(text string) []string {
	var links []string
	for _, l := range strings.Split(Text(text), "\n") {
		if l = strings.TrimSpace(l); link.LooksLikeNodeURL(l) {
			links = append(links, l)
		}
	}
	return links
}

// decoded is the text inside a base64 one: a subscription is often a list of
// links in base64, sometimes a whole document. Anything else is returned as it
// was.
func decoded(text string) string {
	sample := text
	if len(sample) > 500 {
		sample = sample[:500]
	}
	if strings.Contains(sample, "://") {
		return text // already config URLs
	}
	cleaned := strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', ' ', '\t':
			return -1
		}
		return r
	}, strings.TrimSpace(text))
	if cleaned == "" {
		return text
	}
	for _, dec := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
	} {
		plain, err := dec(cleaned)
		if err != nil {
			continue
		}
		if t := string(plain); strings.Contains(t, "://") || fromDocument(t) != t {
			return t
		}
	}
	return text
}

// fromDocument turns a document that describes configurations without a link on
// any line into links, one a line: a JSON outbound, a whole xray or sing-box
// configuration or an array of them (vair-json:// links), or a Clash document's
// proxies (internal/link/clash.go). Anything else is returned as it was.
func fromDocument(text string) string {
	if links, ok := link.JSONConfigsInText(text); ok {
		return strings.Join(links, "\n")
	}
	if links, ok := link.ClashConfigsInText(text); ok {
		return strings.Join(links, "\n")
	}
	return text
}
