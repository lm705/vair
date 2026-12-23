package core

import (
	neturl "net/url"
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
// The endpoints are the ones each service uses to tell a client it is not
// welcome — not the front page, which is usually served to everyone and proves
// nothing.
var builtinUnlockServices = []unlockService{
	{
		ID: "chatgpt", Name: "ChatGPT",
		URL: "https://chatgpt.com/cdn-cgi/trace",
		// Cloudflare's trace names the country it sees; anything else is a
		// challenge page. OpenAI refuses a list of countries outright with 403.
		OpenIf:  []string{"loc="},
		Builtin: true,
	},
	{
		ID: "claude", Name: "Claude",
		URL:     "https://claude.ai/cdn-cgi/trace",
		OpenIf:  []string{"loc="},
		Builtin: true,
	},
	{
		ID: "gemini", Name: "Gemini",
		URL:       "https://gemini.google.com/",
		BlockedIf: []string{"not available in your country"},
		Builtin:   true,
	},
	{
		ID: "youtube", Name: "YouTube",
		URL:     "https://www.youtube.com/generate_204",
		Builtin: true,
	},
	{
		ID: "netflix", Name: "Netflix",
		URL:       "https://www.netflix.com/title/81280792", // a title with no local rights everywhere
		BlockedIf: []string{"page-not-found"},
		Builtin:   true,
	},
	{
		ID: "spotify", Name: "Spotify",
		URL:     "https://open.spotify.com/",
		Builtin: true,
	},
	{
		ID: "tiktok", Name: "TikTok",
		URL:     "https://www.tiktok.com/",
		Builtin: true,
	},
}

// effectiveUnlockServices is the list to use: what shipped, as edited by the
// user. An empty saved list means nothing has been edited.
func effectiveUnlockServices() []unlockService {
	settingsMu.RLock()
	saved := append([]UnlockServiceDef(nil), appSettings.UnlockServices...)
	settingsMu.RUnlock()
	if len(saved) == 0 {
		return append([]unlockService(nil), builtinUnlockServices...)
	}
	builtinByID := map[string]unlockService{}
	for _, b := range builtinUnlockServices {
		builtinByID[b.ID] = b
	}
	out := make([]unlockService, 0, len(saved))
	for _, d := range saved {
		if strings.TrimSpace(d.ID) == "" || strings.TrimSpace(d.URL) == "" {
			continue
		}
		_, isBuiltin := builtinByID[d.ID]
		out = append(out, unlockService{
			ID:        d.ID,
			Name:      strings.TrimSpace(d.Name),
			URL:       strings.TrimSpace(d.URL),
			OpenIf:    nonEmpty(d.OpenIf),
			BlockedIf: nonEmpty(d.BlockedIf),
			Builtin:   isBuiltin,
		})
	}
	if len(out) == 0 {
		return append([]unlockService(nil), builtinUnlockServices...)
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
