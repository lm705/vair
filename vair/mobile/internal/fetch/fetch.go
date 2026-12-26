// Package fetch asks sites one way and no other: through the server, or around
// the tunnel. Which of them is the caller's to say.
package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"vair/internal/subscription"
)

// Dial opens a connection one way or another.
type Dial func(ctx context.Context, network, addr string) (net.Conn, error)

// Roots are who vouches for a site: nil is everyone the phone trusts. The tests
// have their own.
var Roots *x509.CertPool

// Transport makes the requests of a client go one way.
func Transport(through Dial) *http.Transport {
	return &http.Transport{DialContext: through, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{RootCAs: Roots}}
}

// Get takes a page of no more than so many bytes.
func Get(ctx context.Context, through Dial, address string, most int64) ([]byte, error) {
	tr := Transport(through)
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Transport: tr, CheckRedirect: subscription.Redirect}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, most+1))
	if err == nil && int64(len(data)) > most {
		err = fmt.Errorf("the answer is longer than %d MB", most>>20)
	}
	return data, err
}
