package subscription

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// IsURL reports whether s is a single bare http(s) link.
func IsURL(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// ForLog is a source's address as it may be printed: scheme and host. The rest
// of a subscription link — path and query — is usually the credential itself,
// the panel's token for this user, and what is printed to stderr does not stay
// on screen: on Linux a desktop session sends it to the journal.
func ForLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(source)"
	}
	if (u.Path == "" || u.Path == "/") && u.RawQuery == "" {
		return u.Scheme + "://" + u.Host
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// ErrText is a fetch error without the address in it. Go's HTTP client puts the
// whole URL into its errors — Get "https://…/sub/<token>": … — and this text is
// shown in the tab's list of sources and in its notices, which people copy into
// a bug report or a screenshot. What went wrong is the part after.
func ErrText(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return err.Error()
}

// Status is an answer other than 200.
type Status int

func (s Status) Error() string { return fmt.Sprintf("HTTP %d", int(s)) }

// silence is how long a source may say nothing. A limit on the whole download
// cut off a long list on a slow connection every time.
var silence = 15 * time.Second

const (
	atMost  = 10 * time.Minute
	maxSize = 64 << 20 // about 250 thousand configurations
)

// Read is what a source answers. The client has no timeout of its own: how long
// a source may take is decided here.
func Read(ctx context.Context, client *http.Client, u string, headers map[string]string) (string, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, atMost)
	defer cancel()
	silent := time.AfterFunc(silence, cancel)
	defer silent.Stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	tell := func(err error) error {
		if ctx.Err() != nil {
			return context.DeadlineExceeded
		}
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, tell(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, Status(resp.StatusCode)
	}
	var b strings.Builder
	part := make([]byte, 64<<10)
	for {
		n, err := resp.Body.Read(part)
		silent.Reset(silence)
		b.Write(part[:min(n, maxSize-b.Len())])
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, tell(err)
		}
		if b.Len() == maxSize {
			Logf("warning", "%s holds more than %d MB, the rest is left out", ForLog(u), maxSize>>20)
			break
		}
	}
	return strings.TrimPrefix(b.String(), "\ufeff"), resp.Header, nil
}

// ErrPlainRedirect is shown under the source, in the interface language (see
// srcErrText in reasons.ts).
var ErrPlainRedirect = errors.New("the server redirects to an address without encryption (http)")

// Redirect is the CheckRedirect of a client for sources: it follows one as a
// browser would, with two differences. From https to http it does not: whoever is on the way
// would read the list and could answer with servers of their own. And the next
// server is not told the address it was reached from — in a subscription that
// is the access key, and Go puts it whole into Referer.
func Redirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return ErrPlainRedirect
	}
	req.Header.Del("Referer")
	return nil
}
