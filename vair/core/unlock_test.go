package core

import (
	"context"
	"net/http"
	"os"
	"testing"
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
		{"chatgpt", 200, `{"cookie_consent_required": false}`, unlockOpen},
		{"chatgpt", 200, `{"error": {"code": "unsupported_country"}}`, unlockBlocked},
		{"chatgpt", 403, "error code: 1020", unlockBlocked},
		{"chatgpt", 0, "", unlockFailed},
		{"claude", 401, `{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}`, unlockOpen},
		{"claude", 403, `{"error":{"type":"forbidden","message":"Request not allowed"}}`, unlockBlocked},
		{"gemini", 200, `null,2,1,200,"NLD",null`, unlockOpen},
		{"gemini", 200, `null,2,1,200,"RUS",null`, unlockBlocked},
		{"gemini", 0, "", unlockFailed},
		{"youtube", 204, "", unlockOpen},
		{"youtube", 0, "", unlockFailed},
		{"netflix", 200, "<html>", unlockOpen},
		{"netflix", 200, "Oh no! This title currently isn’t available to watch in your country.", unlockBlocked},
		{"netflix", 0, "", unlockFailed},
		{"spotify", 200, "https://open.spotify.com/\n<html>", unlockOpen},
		{"spotify", 200, "https://www.spotify.com/hk-en/why-not-available/\n<html>", unlockBlocked},
		{"tiktok", 200, "https://www.tiktok.com/hk/about\n<html>", unlockBlocked},
	} {
		s, ok := byID[tc.id]
		if !ok {
			t.Fatalf("no service %q", tc.id)
		}
		if got := s.verdict(tc.status, tc.body, false); got != tc.want {
			t.Errorf("%s (%d, %.20q) = %s, want %s", tc.id, tc.status, tc.body, got, tc.want)
		}
	}
}

// A run refuses what it cannot do rather than starting and finding out.
func TestCheckRefusesWhatItCannotRun(t *testing.T) {
	if got := UnlockCheck("no-such-tab", "", "", nil, nil, nil, nil); got != "no services selected" {
		t.Errorf("no services → %q", got)
	}
	if got := UnlockCheck("no-such-tab", "", "", nil, nil, nil, []string{"chatgpt"}); got != "nothing to check" {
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
	client := unlockClient(http.DefaultTransport.(*http.Transport).Clone())
	for _, s := range effectiveUnlockServices() {
		t.Logf("%-8s %-46s → %s", s.ID, s.URL, probeService(context.Background(), client, s))
	}
}

// A service the user adds is judged by the same evaluator as the ones that
// shipped — that is the whole reason the rule is data and not seven closures.
func TestCustomServicesAreJudgedLikeTheBuiltInOnes(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings.UnlockServices
	appSettings.UnlockServices = []UnlockServiceDef{
		{ID: "bank", Name: "My bank", URL: "https://bank.example/", BlockedIf: []string{"access denied"}},
		{ID: "chatgpt", Name: "GPT", URL: "https://chatgpt.com/cdn-cgi/trace", OpenIf: []string{"loc="}},
		{ID: "claude", Name: "Claude", URL: "https://claude.ai/cdn-cgi/trace", OpenIf: []string{"colo="}},
	}
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings.UnlockServices = saved; settingsMu.Unlock() }()

	eff := effectiveUnlockServices()
	if len(eff) != 3 {
		t.Fatalf("effective list = %d entries, want the saved three", len(eff))
	}
	byID := map[string]unlockService{}
	for _, s := range eff {
		byID[s.ID] = s
	}
	if !byID["chatgpt"].Builtin {
		t.Error("an edited built-in should still be marked as one, or the editor cannot offer to restore it")
	}
	// A copy of the rule a former version shipped is read as today's: that rule
	// answered "open" from every country. A rule the user has made stays.
	if s := byID["chatgpt"]; s.URL != builtinUnlockServices[0].URL || len(s.BlockedIf) == 0 || s.Name != "GPT" {
		t.Errorf("the former rule of ChatGPT is still in use: %+v", s)
	}
	if s := byID["claude"]; s.URL != "https://claude.ai/cdn-cgi/trace" || s.OpenIf[0] != "colo=" {
		t.Errorf("the user's own rule was replaced: %+v", s)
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
		if got := bank.verdict(tc.status, tc.body, false); got != tc.want {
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
