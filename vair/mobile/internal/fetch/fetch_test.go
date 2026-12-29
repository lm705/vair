package fetch

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAnAnswerHasALimit(t *testing.T) {
	code := 200
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write(make([]byte, 100))
	}))
	defer p.Close()
	through := new(net.Dialer).DialContext
	if data, err := Get(t.Context(), through, p.URL, 100); err != nil || len(data) != 100 {
		t.Errorf("%d bytes, %v", len(data), err)
	}
	if data, err := Get(t.Context(), through, p.URL, 99); err == nil {
		t.Errorf("%d bytes where 99 are allowed", len(data))
	}
	code = 404
	if _, err := Get(t.Context(), through, p.URL, 100); err == nil || err.Error() != "HTTP 404" {
		t.Error(err)
	}
}
