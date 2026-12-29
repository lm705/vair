package phone

import "regexp"

var (
	// Words with dots between them, the last of which begins with a letter; in any
	// alphabet, as names have them.
	aName     = regexp.MustCompile(`(?:[\p{L}\p{N}_](?:[\p{L}\p{N}_-]*[\p{L}\p{N}_])?\.)+\p{L}(?:[\p{L}\p{N}_-]*[\p{L}\p{N}_])?\.?`)
	anAddress = regexp.MustCompile(`(?i)\b\d{1,3}(?:\.\d{1,3}){3}\b|` +
		`\[?(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:)+(?:(?::[0-9a-f]{1,4})+|:)|::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?)(?:%\w+)?\]?`)
)

// Nameless is an engine's message without the names and the addresses in it.
// They are the sites the user opens and the user's server, and the log is there
// to be sent to somebody.
func Nameless(text string) string {
	return anAddress.ReplaceAllString(aName.ReplaceAllString(text, "(name)"), "(address)")
}
