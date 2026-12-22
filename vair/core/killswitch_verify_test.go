//go:build windows

package core

import "testing"

// A block that is installed is not the same as traffic that is blocked. This is
// the case that made the setting a lie on a real machine: every command
// succeeded, the marker was written, the interface said the switch was on — and
// the profile the machine was actually using had its firewall switched off, so
// nothing was filtered at all.
func TestABlockThatIsNotInForceIsCalledOut(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want string // "" = the block is real; otherwise the phrase to expect in the reason
	}{
		{
			name: "the profile in use is blocking",
			out:  "ACTIVE:Public\nPROFILE:Domain=True/NotConfigured\nPROFILE:Private=True/Block\nPROFILE:Public=True/Block",
			want: "",
		},
		{
			name: "the firewall is off for the network in use",
			out:  "ACTIVE:Public\nPROFILE:Private=True/Block\nPROFILE:Public=False/Block",
			want: "switched off",
		},
		{
			name: "the block did not take on the profile in use",
			out:  "ACTIVE:Private\nPROFILE:Private=True/Allow\nPROFILE:Public=True/Block",
			want: "did not take",
		},
		{
			name: "a domain network is named differently by the two commands",
			out:  "ACTIVE:DomainAuthenticated\nPROFILE:Domain=False/Block\nPROFILE:Public=True/Block",
			want: "switched off",
		},
		{
			name: "no network at all: nothing to accuse anyone of",
			out:  "ACTIVE:\nPROFILE:Public=False/Allow",
			want: "",
		},
		{
			name: "two networks, one of them unprotected",
			out:  "ACTIVE:Private,Public\nPROFILE:Private=True/Block\nPROFILE:Public=False/Block",
			want: "switched off",
		},
	}
	for _, c := range cases {
		active, profiles := parseFirewallState(c.out)
		got := blockGapReason(active, profiles)
		if c.want == "" && got != "" {
			t.Errorf("%s: reported %q, want nothing", c.name, got)
		}
		if c.want != "" && !contains(got, c.want) {
			t.Errorf("%s: reported %q, want it to mention %q", c.name, got, c.want)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
