package subscription

import (
	"context"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"vair/internal/link"
)

// Meta is what a subscription says of itself: traffic quota / expiry (from the
// Subscription-Userinfo response header used by Marzban/3x-ui/Remnawave panels)
// and title / update-interval / date / count (from those response headers OR the
// leading "#"-comment lines static raw files embed, since a static file can't set
// its own HTTP headers). All fields are best-effort — anything missing stays zero.
type Meta struct {
	Title          string   `json:"title,omitempty"`
	URL            string   `json:"url,omitempty"`   // source URL this metadata came from
	Error          string   `json:"error,omitempty"` // set by the caller when the source failed to load
	Upload         int64    `json:"upload,omitempty"`
	Download       int64    `json:"download,omitempty"`
	Total          int64    `json:"total,omitempty"`
	Expire         int64    `json:"expire,omitempty"`
	UpdateInterval string   `json:"update_interval,omitempty"`
	Updated        string   `json:"updated,omitempty"`
	Count          int      `json:"count,omitempty"`
	Info           string   `json:"info,omitempty"`
	Notes          []string `json:"notes,omitempty"` // any other leading "#"-comment lines, verbatim
}

func (m *Meta) empty() bool {
	return m.Title == "" && m.Total == 0 && m.Expire == 0 && m.Upload == 0 &&
		m.Download == 0 && m.UpdateInterval == "" && m.Updated == "" && m.Count == 0 &&
		m.Info == "" && len(m.Notes) == 0
}

// Fetch asks a subscription for its configurations, a link each, and for what it
// says of itself in the response headers or in the leading "#"-comments of the
// body. meta is nil when it says nothing. The client decides the way there.
func Fetch(ctx context.Context, client *http.Client, u, userAgent string) (links []string, meta *Meta, err error) {
	text, headers, err := Read(ctx, client, u, map[string]string{"User-Agent": userAgent})
	if err != nil {
		return nil, nil, err
	}

	// Metadata: response headers first (panels), then the leading "#"-comments
	// (static files). Parse comments from the RAW text — for a base64 body there
	// are none, and a plaintext body keeps them at the very top.
	meta = &Meta{}
	parseHeaders(headers, meta)
	parseComments(text, meta)
	meta.cut()

	links = Links(text)
	if meta.empty() {
		return links, nil, nil
	}
	meta.URL = u
	if meta.Count == 0 { // panels don't send a count — show how many we got
		meta.Count = len(links)
	}
	return links, meta, nil
}

// parseHeaders fills meta from the subscription HTTP response headers.
func parseHeaders(headers http.Header, meta *Meta) {
	if ui := headers.Get("Subscription-Userinfo"); ui != "" {
		// "upload=…; download=…; total=…; expire=…" (bytes; expire is unix seconds)
		for _, kv := range strings.Split(ui, ";") {
			kv = strings.TrimSpace(kv)
			eq := strings.IndexByte(kv, '=')
			if eq < 0 {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(kv[:eq]))
			n, _ := strconv.ParseInt(strings.TrimSpace(kv[eq+1:]), 10, 64)
			switch key {
			case "upload":
				meta.Upload = n
			case "download":
				meta.Download = n
			case "total":
				meta.Total = n
			case "expire":
				meta.Expire = unixSeconds(n)
			}
		}
	}
	if t := headers.Get("Profile-Title"); t != "" && meta.Title == "" {
		meta.Title = profileTitle(t)
	}
	if iv := headers.Get("Profile-Update-Interval"); iv != "" && meta.UpdateInterval == "" {
		meta.UpdateInterval = strings.TrimSpace(iv)
	}
}

// lastSecond is the end of the year 9999: no calendar has a date beyond it.
const lastSecond = 253402300799

// unixSeconds is a moment in seconds: some panels give it in milliseconds. Zero is
// one that is none.
func unixSeconds(n int64) int64 {
	if n > lastSecond {
		n /= 1000
	}
	if n < 0 || n > lastSecond {
		return 0
	}
	return n
}

// cut keeps what is one line in a window from being a book.
func (m *Meta) cut() {
	for _, s := range []*string{&m.Title, &m.UpdateInterval, &m.Updated} {
		*s = link.CutText(*s, 300)
	}
}

// profileTitle handles the "base64:<b64>" form (and bare base64) some
// panels use for Profile-Title; falls back to the raw value.
//
// A BARE value is only decoded when the result is sane text (valid UTF-8, no
// control characters): plenty of ordinary titles are accidentally valid base64
// ("VairVPN1"), and blindly decoding those turned a readable name into binary
// noise. An explicit "base64:" prefix is always honoured.
func profileTitle(s string) string {
	s = strings.TrimSpace(s)
	tagged := strings.HasPrefix(s, "base64:")
	raw := strings.TrimSpace(strings.TrimPrefix(s, "base64:"))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding} {
		dec, err := enc.DecodeString(raw)
		if err != nil || len(dec) == 0 {
			continue
		}
		out := strings.TrimSpace(string(dec))
		if tagged || isPlainText(out) {
			return out
		}
	}
	if tagged {
		return raw // tagged but undecodable — at least drop the marker
	}
	return s
}

// isPlainText reports whether s is valid UTF-8 without control characters —
// the guard that keeps a coincidentally-base64 title from being "decoded".
func isPlainText(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 && r != '\t' {
			return false
		}
		if r == 0xFFFD {
			return false // replacement char = mis-decoded bytes
		}
	}
	return true
}

// parseComments scans the leading "#"-comment block of a static subscription
// file. It recognises a few well-known fields (title / update-interval / date /
// count) across English and Russian wording, filling only what a header didn't
// already provide, and collects EVERY other comment line verbatim into Notes —
// so any description the author wrote is shown, not just hard-coded keys. Stops
// at the first config line (or after a small cap) so it never walks a huge body.
func parseComments(text string, meta *Meta) {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if i > 100 {
			break
		}
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if !strings.HasPrefix(l, "#") {
			if link.LooksLikeNodeURL(l) {
				break // reached the configs — no more metadata above
			}
			continue
		}
		// Strip ALL leading '#', then drop pure separator lines ("######",
		// "# ====", "# ----") which carry no description.
		body := strings.TrimSpace(strings.TrimLeft(l, "#"))
		if body == "" || strings.Trim(body, "=-*_~ \t") == "" {
			continue
		}
		key, val := "", body
		if colon := strings.IndexByte(body, ':'); colon >= 0 {
			key = strings.ToLower(strings.TrimSpace(body[:colon]))
			val = strings.TrimSpace(body[colon+1:])
		}
		consumed := false
		switch {
		case (strings.HasPrefix(key, "profile-title") || key == "title" || key == "название") && val != "" && meta.Title == "":
			// Same "base64:<b64>" form as the HTTP header (feeds put the encoded
			// title in a #profile-title comment too) — decode it, else the raw
			// "base64:8J+Gky…" string would be shown as the subscription name.
			meta.Title, consumed = profileTitle(val), true
		case strings.HasPrefix(key, "profile-update-interval") && val != "" && meta.UpdateInterval == "":
			meta.UpdateInterval, consumed = val, true
		case (strings.HasPrefix(key, "date") || strings.Contains(key, "updated") || strings.Contains(key, "обнов") || key == "дата") && val != "" && meta.Updated == "":
			meta.Updated, consumed = val, true
		case (key == "count" || strings.Contains(key, "конфиг") || strings.Contains(key, "config") ||
			strings.Contains(key, "количеств") || strings.Contains(key, "nodes") ||
			strings.Contains(key, "servers") || strings.Contains(key, "серверов")) && meta.Count == 0:
			if f := strings.Fields(val); len(f) > 0 {
				if n, err := strconv.Atoi(strings.Trim(f[0], ",.")); err == nil {
					meta.Count, consumed = n, true
				}
			}
		}
		// Anything not pulled into a structured field is a free-form description
		// (announcements, usage rules, contacts, …) — keep it so it's shown.
		if !consumed && len(meta.Notes) < 8 {
			meta.Notes = append(meta.Notes, link.CutText(body, 300))
		}
	}
}
