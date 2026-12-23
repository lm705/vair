package core

import (
	neturl "net/url"
	"slices"
	"strconv"
	"strings"
)

// The services the check asks about: the list that ships, the user's own, and
// how an answer is read.

// unlockService is one thing to check.
//
// The rule for reading an answer is data, not code, and that is deliberate: the
// seven services below were seven hand-written closures that all said the same
// three things in slightly different words, and a list the user can add to
// cannot have a closure per entry anyway. One evaluator, one shape, and a
// service somebody adds tomorrow is as expressive as the ones that shipped.
type unlockService struct {
	ID   string
	Name string
	URL  string
	// OpenIf: when set, the answer counts as open only if it contains one of
	// these. Cloudflare's trace naming a country is the example — a 200 that
	// does not say "loc=" is a challenge page, not an answer.
	OpenIf []string
	// BlockedIf: any of these in the answer is a refusal, whatever the status.
	// A regional block is usually a 200 with a particular page.
	BlockedIf []string
	// Builtin marks a service that shipped with the program, so the editor can
	// offer "restore" rather than only "delete".
	Builtin bool
}

// verdict turns one response into one answer; status 0 is no response. cut is an
// answer that broke off, or is longer than what was read of it: what it does not
// contain is not known then.
func (s unlockService) verdict(status int, body string, cut bool) unlockState {
	has := func(markers []string) bool {
		for _, m := range markers {
			if m != "" && strings.Contains(body, m) {
				return true
			}
		}
		return false
	}
	switch {
	case status == 0:
		return unlockFailed
	case has(s.BlockedIf):
		return unlockBlocked
	// Too many requests, or a fault of the service's own: said to everybody. It
	// used to read as a refusal of this server.
	case status == 429 || status >= 500:
		return unlockFailed
	// How a service that refuses a country says so, when it says it with a status.
	case status == 403 || status == 451:
		return unlockBlocked
	case has(s.OpenIf):
		return unlockOpen
	case cut && len(s.OpenIf)+len(s.BlockedIf) > 0:
		return unlockFailed
	case len(s.OpenIf) == 0 && status >= 200 && status < 400:
		return unlockOpen
	}
	return unlockBlocked
}

type unlockState string

const (
	unlockOpen    unlockState = "open"    // it works from this server
	unlockBlocked unlockState = "blocked" // it answered, and said no
	unlockFailed  unlockState = "failed"  // it did not answer at all
)

// builtinUnlockServices is the list as it ships, in the order the panel shows
// it. The user's own list starts as a copy of this one.
//
// Where a service has one, the address is of the interface that says no by
// country, not of its front page: that is served to everybody, or put behind a
// check for robots, and proves nothing.
var builtinUnlockServices = []unlockService{
	{
		ID: "chatgpt", Name: "ChatGPT",
		URL:       "https://api.openai.com/compliance/cookie_requirements",
		OpenIf:    []string{"cookie_consent_required"},
		BlockedIf: []string{"unsupported_country"},
	},
	{
		// The API, asked without a key: "who are you" where Claude is offered,
		// 403 "Request not allowed" where it is not.
		ID: "claude", Name: "Claude",
		URL:    "https://api.anthropic.com/v1/models",
		OpenIf: []string{"authentication_error"},
	},
	{
		// The page is the same everywhere and holds the country Google sees; these
		// are the ones missing from Google's list of where Gemini is offered.
		ID: "gemini", Name: "Gemini",
		URL: "https://gemini.google.com/",
		BlockedIf: []string{
			`,2,1,200,"RUS"`, `,2,1,200,"BLR"`, `,2,1,200,"CHN"`, `,2,1,200,"IRN"`,
			`,2,1,200,"PRK"`, `,2,1,200,"SYR"`, `,2,1,200,"CUB"`, `,2,1,200,"AFG"`,
		},
	},
	{
		ID: "youtube", Name: "YouTube",
		URL: "https://www.youtube.com/generate_204",
	},
	{
		// A title of another studio: Netflix shows only its own to an address it
		// takes for a VPN's.
		ID: "netflix", Name: "Netflix",
		URL:       "https://www.netflix.com/title/70143836",
		BlockedIf: []string{"Oh no!"},
	},
	{
		ID: "spotify", Name: "Spotify",
		URL:       "https://open.spotify.com/",
		BlockedIf: []string{"why-not-available"},
	},
	{
		ID: "tiktok", Name: "TikTok",
		URL:       "https://www.tiktok.com/",
		BlockedIf: []string{"tiktok.com/hk/"},
	},
}

// formerUnlockServices are the rules of versions up to 3.1.0. A list the user
// has edited holds a copy of them, and the copies left as they were are read as
// the rules of today: the first two of these answered the same from every
// country, and the page of the fourth never held its words.
var formerUnlockServices = []unlockService{
	{ID: "chatgpt", URL: "https://chatgpt.com/cdn-cgi/trace", OpenIf: []string{"loc="}},
	{ID: "claude", URL: "https://claude.ai/cdn-cgi/trace", OpenIf: []string{"loc="}},
	{ID: "gemini", URL: "https://gemini.google.com/", BlockedIf: []string{"not available in your country"}},
	{ID: "netflix", URL: "https://www.netflix.com/title/81280792", BlockedIf: []string{"page-not-found"}},
	{ID: "spotify", URL: "https://open.spotify.com/"},
	{ID: "tiktok", URL: "https://www.tiktok.com/"},
}

// sameRule reports whether two services are the same question, read the same
// way.
func (s unlockService) sameRule(o unlockService) bool {
	return s.ID == o.ID && s.URL == o.URL && slices.Equal(s.OpenIf, o.OpenIf) && slices.Equal(s.BlockedIf, o.BlockedIf)
}

// effectiveUnlockServices is the list to use: what shipped, as edited by the
// user. An empty saved list means nothing has been edited.
func effectiveUnlockServices() []unlockService {
	settingsMu.RLock()
	saved := append([]UnlockServiceDef(nil), appSettings.UnlockServices...)
	settingsMu.RUnlock()
	builtin := map[string]unlockService{}
	for _, b := range builtinUnlockServices {
		builtin[b.ID] = b
	}
	var out []unlockService
	for _, d := range saved {
		s := unlockService{
			ID:        d.ID,
			Name:      strings.TrimSpace(d.Name),
			URL:       strings.TrimSpace(d.URL),
			OpenIf:    nonEmpty(d.OpenIf),
			BlockedIf: nonEmpty(d.BlockedIf),
		}
		if strings.TrimSpace(s.ID) == "" || s.URL == "" {
			continue
		}
		if slices.ContainsFunc(formerUnlockServices, s.sameRule) {
			now := builtin[s.ID]
			s.URL, s.OpenIf, s.BlockedIf = now.URL, now.OpenIf, now.BlockedIf
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		out = append(out, builtinUnlockServices...)
	}
	for i := range out {
		_, out[i].Builtin = builtin[out[i].ID]
	}
	return out
}

// nonEmpty drops blank markers, which an editor with an empty field produces and
// which would otherwise match every answer.
func nonEmpty(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// UnlockService is one entry of the list the panel offers, and one row of its
// editor. The markers are exposed because a service the user adds is only as
// good as its rule for reading an answer.
type UnlockService struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	URL       string   `json:"url"`
	OpenIf    []string `json:"open_if,omitempty"`
	BlockedIf []string `json:"blocked_if,omitempty"`
	Builtin   bool     `json:"builtin"`
}

// UnlockServices lists what can be checked.
func UnlockServices() []UnlockService {
	eff := effectiveUnlockServices()
	out := make([]UnlockService, 0, len(eff))
	for _, s := range eff {
		out = append(out, UnlockService{
			ID: s.ID, Name: s.Name, URL: s.URL,
			OpenIf: s.OpenIf, BlockedIf: s.BlockedIf, Builtin: s.Builtin,
		})
	}
	return out
}

// SetUnlockServices saves the edited list. An entry with no id or an address
// that is not a web address is dropped; an empty list means "back to what
// shipped". Ids are made unique: two services sharing one overwrote each
// other's answers and were picked together.
func SetUnlockServices(list []UnlockService) {
	defs := make([]UnlockServiceDef, 0, len(list))
	seen := map[string]bool{}
	for _, s := range list {
		id := strings.TrimSpace(s.ID)
		url := strings.TrimSpace(s.URL)
		if id == "" || !isWebAddress(url) {
			continue
		}
		for base, n := id, 2; seen[id]; n++ {
			id = base + "-" + strconv.Itoa(n)
		}
		seen[id] = true
		name := strings.TrimSpace(s.Name)
		if name == "" {
			name = id
		}
		defs = append(defs, UnlockServiceDef{
			ID: id, Name: name, URL: url,
			OpenIf: nonEmpty(s.OpenIf), BlockedIf: nonEmpty(s.BlockedIf),
		})
	}
	settingsMu.Lock()
	appSettings.UnlockServices = defs
	settingsMu.Unlock()
	saveSettings()
}

// isWebAddress is an http(s) address with a host in it.
func isWebAddress(s string) bool {
	u, err := neturl.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && strings.Contains(u.Host, ".")
}
