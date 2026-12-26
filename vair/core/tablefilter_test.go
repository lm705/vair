package core

import (
	"testing"

	"vair/internal/subscription"
)

// Codes are compared whole: ss does not find vless, tls is a security and not a
// word in a name, hy2 and wg are the protocols they abbreviate.
func TestTheTableFilterComparesCodesWhole(t *testing.T) {
	key := func(proto, chip, net, sec, name, host string) *sortKey {
		return &sortKey{protocol: proto, chip: chip, network: net, security: sec, nameSearch: name, host: host}
	}
	vless := key("vless", "vless", "tcp", "none", "tls-named-node", "185.1.1.1")
	vmess := key("vmess", "vmess", "ws", "tls", "m", "192.0.2.11")
	ss := key("ss", "ss", "tcp", "none", "s", "192.0.2.12")
	hy2 := key("hysteria2", "hysteria2", "", "tls", "h", "192.0.2.13")
	h2 := key("vless", "vless", "http", "tls", "x", "192.0.2.14")
	cases := []struct {
		q    string
		k    *sortKey
		want bool
	}{
		{"ss", vless, false}, {"ss", vmess, false}, {"ss", ss, true}, {"type:ss", vless, false},
		{"tls", vless, false}, {"security:tls", vless, false}, {"tls", vmess, true},
		{"hy2", hy2, true}, {"type:hy2", hy2, true},
		{"h2", h2, true}, {"transport:h2", h2, true}, {"ws", vless, false},
		{"vle", vless, true},          // part of a word that is not a code: still a part
		{"host:185.", vless, true},    // host: contains
		{"name:tls", vless, true},     // the name still finds its words
		{"germany+tls", vmess, false}, // AND across columns
	}
	for _, c := range cases {
		if got := filterTermsMatch(parseFilterTerms(c.q), c.k); got != c.want {
			t.Errorf("%q on %+v: %v, want %v", c.q, *c.k, got, c.want)
		}
	}
}

// The tab list tells the table how much a tab holds beyond what is shown, and
// why its source did not load.
func TestTheTabListSaysWhatTheTableCannotSee(t *testing.T) {
	const tab = "tbl-facts"
	withScratchTab(t, tab)
	PasteChunk(tab, configLines("AAA", "BBB"))
	state.mu.Lock()
	state.tabs[1].ExcludeFilter = []string{"name:a", "name:b"}
	state.tabs[1].Subs = []subscription.Meta{{URL: "https://example.invalid/x", Error: "HTTP 404"}}
	state.mu.Unlock()
	var dto TabDTO
	for _, d := range Tabs() {
		if d.ID == tab {
			dto = d
		}
	}
	if dto.Count != 0 || dto.All != 2 || dto.SourceError != "HTTP 404" {
		t.Errorf("%+v", dto)
	}
}
