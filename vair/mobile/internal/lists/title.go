package lists

import (
	"cmp"
	"net/url"
	"path"
	"strings"

	"vair/internal/subscription"
)

// Title is what a list is called: by the user, or as the first of its sources.
func (l List) Title() string {
	if l.Name != "" || len(l.Sources) == 0 {
		return l.Name
	}
	return l.Sources[0].Title()
}

// Title is what a source is called: by itself, by its address, or by its site when
// there is no more to go by.
func (s Source) Title() string {
	return cmp.Or(s.About.Title, named(s.Address), strings.TrimPrefix(strings.TrimSuffix(subscription.ForLog(s.Address), "/…"), "https://"))
}

// files are the sites whose addresses end with the name of a file, and how many
// parts such an address has at the least. Of any other site the end may be the
// key to the subscription, and is not to be shown.
var files = map[string]int{
	"raw.githubusercontent.com":  4, // owner/repository/branch/file
	"gist.githubusercontent.com": 4, // owner/number/raw/file
	"github.com":                 5, // owner/repository/raw/branch/file
}

// named is the name in an address: what stands after its #, or the file's, without
// the ending.
func named(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	if name := strings.TrimSpace(u.Fragment); name != "" {
		return name
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	least := files[strings.ToLower(u.Hostname())]
	file := parts[len(parts)-1]
	if least == 0 || len(parts) < least || len(file) == 40 && strings.Trim(file, "0123456789abcdef") == "" { // a revision
		return ""
	}
	return cmp.Or(strings.TrimSuffix(file, path.Ext(file)), file)
}
