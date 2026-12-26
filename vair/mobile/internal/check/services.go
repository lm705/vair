package check

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"vair/mobile/internal/fetch"
)

// What a service says to a server's address.
const (
	Open    = "open"    // it works from there
	Refused = "refused" // it answered, and said no
	Unknown = "unknown" // it did not say
)

// service is one to be asked, and how its answer is read.
type service struct {
	name, url string
	openIf    []string // the answer is a yes only with one of these in it
	refusedIf []string // and a no with one of these, whatever the status
}

// services are the desktop program's (core/unlockservices.go, where each rule is
// explained); services_test.go compares them.
var services = []service{
	{name: "ChatGPT", url: "https://api.openai.com/compliance/cookie_requirements",
		openIf: []string{"cookie_consent_required"}, refusedIf: []string{"unsupported_country"}},
	{name: "Claude", url: "https://api.anthropic.com/v1/models", openIf: []string{"authentication_error"}},
	{name: "Gemini", url: "https://gemini.google.com/", refusedIf: []string{
		`,2,1,200,"RUS"`, `,2,1,200,"BLR"`, `,2,1,200,"CHN"`, `,2,1,200,"IRN"`,
		`,2,1,200,"PRK"`, `,2,1,200,"SYR"`, `,2,1,200,"CUB"`, `,2,1,200,"AFG"`}},
	{name: "YouTube", url: "https://www.youtube.com/generate_204"},
	{name: "Netflix", url: "https://www.netflix.com/title/70143836", refusedIf: []string{"Oh no!"}},
	{name: "Spotify", url: "https://open.spotify.com/", refusedIf: []string{"why-not-available"}},
	{name: "TikTok", url: "https://www.tiktok.com/", refusedIf: []string{"tiktok.com/hk/"}},
}

// Services are the names of what Ask Services asks, in the order to show them in.
func Services() (names []string) {
	for _, s := range services {
		names = append(names, s.name)
	}
	return names
}

const (
	serviceTime = 10 * time.Second
	servicePage = 1 << 20 // read of an answer whose words matter

	// Several of them answer anything but a browser with a page for robots.
	browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

// AskServices asks each of the services whether it works from the server's
// address.
func AskServices(ctx context.Context, through fetch.Dial) map[string]string {
	tr := fetch.Transport(through)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: serviceTime, CheckRedirect: func(_ *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	var mu sync.Mutex
	var all sync.WaitGroup
	out := map[string]string{}
	for _, s := range services {
		all.Go(func() {
			said := s.ask(ctx, client)
			mu.Lock()
			out[s.name] = said
			mu.Unlock()
		})
	}
	all.Wait()
	return out
}

func (s service) ask(ctx context.Context, client *http.Client) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return Unknown
	}
	req.Header.Set("User-Agent", browser)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return Unknown
	}
	defer resp.Body.Close()
	if resp.Header.Get("Cf-Mitigated") == "challenge" {
		return Unknown // "prove that you are not a robot"
	}
	// The address a refusal leads to often says so itself.
	answer, cut := resp.Request.URL.String()+"\n", false
	if len(s.openIf)+len(s.refusedIf) > 0 {
		body, err := io.ReadAll(io.LimitReader(resp.Body, servicePage))
		answer, cut = answer+string(body), err != nil || len(body) == servicePage
	}
	return s.read(resp.StatusCode, answer, cut)
}

// read turns an answer into what it says. cut is one that broke off, or is longer
// than what was read of it: what it does not have in it is not known then.
func (s service) read(status int, answer string, cut bool) string {
	has := func(words []string) bool {
		for _, w := range words {
			if strings.Contains(answer, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has(s.refusedIf):
		return Refused
	case status == http.StatusTooManyRequests || status >= 500:
		return Unknown // said to everybody
	case status == http.StatusForbidden || status == http.StatusUnavailableForLegalReasons:
		return Refused
	case has(s.openIf):
		return Open
	case cut && len(s.openIf)+len(s.refusedIf) > 0:
		return Unknown
	case len(s.openIf) == 0 && status >= 200 && status < 400:
		return Open
	}
	return Refused
}
