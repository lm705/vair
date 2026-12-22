package core

import (
	"net/http"
	"os"
	"testing"
	"time"
)

// Reading the answer is the whole feature: a refusal for the country arrives as
// a normal response, and a check that only looks at "did the request succeed"
// reports every blocked service as working.
func TestVerdictsReadTheAnswer(t *testing.T) {
	byID := map[string]unlockService{}
	for _, s := range effectiveUnlockServices() {
		byID[s.ID] = s
	}
	for _, tc := range []struct {
		id     string
		status int
		body   string
		want   unlockState
	}{
		{"chatgpt", 200, "fl=abc\nloc=NL\n", unlockOpen},
		{"chatgpt", 403, "error code: 1020", unlockBlocked},
		{"chatgpt", 0, "", unlockFailed},
		{"claude", 200, "loc=DE", unlockOpen},
		{"claude", 403, "", unlockBlocked},
		{"gemini", 200, "<html>…", unlockOpen},
		{"gemini", 200, "Gemini is not available in your country yet", unlockBlocked},
		{"gemini", 0, "", unlockFailed},
		{"youtube", 204, "", unlockOpen},
		{"youtube", 0, "", unlockFailed},
		{"netflix", 200, "<html>", unlockOpen},
		{"netflix", 404, "page-not-found", unlockBlocked},
		{"netflix", 0, "", unlockFailed},
	} {
		s, ok := byID[tc.id]
		if !ok {
			t.Fatalf("no service %q", tc.id)
		}
		if got := s.verdict(tc.status, tc.body); got != tc.want {
			t.Errorf("%s (%d, %.20q) = %s, want %s", tc.id, tc.status, tc.body, got, tc.want)
		}
	}
}

// A run refuses what it cannot do rather than starting and finding out.
func TestCheckRefusesWhatItCannotRun(t *testing.T) {
	if got := UnlockCheck("no-such-tab", "", "", nil, nil, nil); got != "no services selected" {
		t.Errorf("no services → %q", got)
	}
	if got := UnlockCheck("no-such-tab", "", "", nil, nil, []string{"chatgpt"}); got != "nothing to check" {
		t.Errorf("empty tab → %q", got)
	}
	if s := UnlockState(); s.Running {
		t.Error("a refused run left the state marked as running")
	}
}

// The endpoints have to be the ones that answer. Run with VAIR_LIVE=1; it says
// what each service replies from wherever this machine is.
func TestUnlockProbesAgainstTheRealServices(t *testing.T) {
	if os.Getenv("VAIR_LIVE") == "" {
		t.Skip("network test: VAIR_LIVE=1 to run")
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, s := range effectiveUnlockServices() {
		t.Logf("%-8s %-46s → %s", s.ID, s.URL, probeService(client, s))
	}
}

// A service the user adds is judged by the same evaluator as the ones that
// shipped — that is the whole reason the rule is data and not seven closures.
func TestCustomServicesAreJudgedLikeTheBuiltInOnes(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings.UnlockServices
	appSettings.UnlockServices = []UnlockServiceDef{
		{ID: "bank", Name: "My bank", URL: "https://bank.example/", BlockedIf: []string{"access denied"}},
		{ID: "chatgpt", Name: "ChatGPT", URL: "https://chatgpt.com/cdn-cgi/trace", OpenIf: []string{"loc="}},
	}
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings.UnlockServices = saved; settingsMu.Unlock() }()

	eff := effectiveUnlockServices()
	if len(eff) != 2 {
		t.Fatalf("effective list = %d entries, want the saved two", len(eff))
	}
	byID := map[string]unlockService{}
	for _, s := range eff {
		byID[s.ID] = s
	}
	if !byID["chatgpt"].Builtin {
		t.Error("an edited built-in should still be marked as one, or the editor cannot offer to restore it")
	}
	if byID["bank"].Builtin {
		t.Error("a service the user invented is not a built-in")
	}
	bank := byID["bank"]
	for _, tc := range []struct {
		status int
		body   string
		want   unlockState
	}{
		{200, "<html>welcome", unlockOpen},
		{200, "access denied for your region", unlockBlocked},
		{403, "", unlockBlocked},
		{0, "", unlockFailed},
	} {
		if got := bank.verdict(tc.status, tc.body); got != tc.want {
			t.Errorf("bank (%d, %.20q) = %s, want %s", tc.status, tc.body, got, tc.want)
		}
	}
}

// The answers outlive the panel: "which of these opens ChatGPT" is a question
// about the list, and the table's filter asks it with unlock:chatgpt.
func TestUnlockAnswersFeedTheFilter(t *testing.T) {
	raw := "vless://x@example.com:443#test"
	rememberUnlock(raw, "chatgpt", unlockOpen)
	rememberUnlock(raw, "netflix", unlockBlocked)
	if !unlockOpens(raw, "chatgpt") {
		t.Error("an open answer did not reach the filter")
	}
	if unlockOpens(raw, "netflix") {
		t.Error("a refusal counted as open")
	}
	if unlockOpens(raw, "spotify") {
		t.Error("a service nobody checked counted as open")
	}
	if unlockOpens("vless://other", "chatgpt") {
		t.Error("the answer was credited to the wrong config")
	}
}
