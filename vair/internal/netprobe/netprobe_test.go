package netprobe

import (
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strconv"
	"strings"
	"testing"
	"time"
)

// traceGet makes one request the way the tunnel check does and returns what
// Trace.why makes of its failure.
func traceGet(t *testing.T, url string, timeout time.Duration) string {
	t.Helper()
	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	pt := &Trace{}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), pt.ClientTrace()))
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("GET %s succeeded; the test wants it to fail", url)
	}
	return pt.Why(err, timeout)
}

// "No traffic" covered faults with different culprits. The log line has to say
// which step the request stopped at.
func TestTheCheckSaysWhereItStopped(t *testing.T) {
	t.Run("refused connection", func(t *testing.T) {
		port := closedPort(t)
		why := traceGet(t, "http://127.0.0.1:"+strconv.Itoa(port)+"/generate_204", 2*time.Second)
		if !strings.HasPrefix(why, "connecting to 127.0.0.1:"+strconv.Itoa(port)+" failed") {
			t.Errorf("why = %q, want the connection step and its error", why)
		}
	})

	t.Run("TLS nobody answers", func(t *testing.T) {
		// Accepts the connection and says nothing: a handshake that never ends.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
			}
		}()
		why := traceGet(t, "https://"+ln.Addr().String()+"/generate_204", 400*time.Millisecond)
		if !strings.Contains(why, "connected to "+ln.Addr().String()) || !strings.Contains(why, "TLS handshake: no answer within") {
			t.Errorf("why = %q, want a completed connection and a handshake with no answer", why)
		}
	})

	t.Run("request with no answer", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
		defer srv.Close()
		defer close(release)
		why := traceGet(t, srv.URL+"/generate_204", 400*time.Millisecond)
		if !strings.Contains(why, "request sent: no answer within") {
			t.Errorf("why = %q, want the request sent and no answer", why)
		}
	})

	t.Run("name that does not resolve", func(t *testing.T) {
		// A resolver that answers every name (a fake-IP one, say) gets past the
		// lookup; either way the line starts from the name.
		why := traceGet(t, "http://vair-check.invalid/generate_204", 5*time.Second)
		if !strings.HasPrefix(why, "looking up vair-check.invalid") && !strings.HasPrefix(why, "vair-check.invalid → ") {
			t.Errorf("why = %q, want the name lookup as the first step", why)
		}
	})
}

// A step that never finished is told apart from one that finished with an
// error, and the finished steps before it are listed with their times.
func TestProbeTraceWhyOrdersTheSteps(t *testing.T) {
	t0 := time.Now()
	p := &Trace{
		host: "www.gstatic.com", dnsStart: t0, dnsDone: t0.Add(30 * time.Millisecond), dnsAddr: "142.250.74.3",
		connAddr: "142.250.74.3:443", connStart: t0.Add(40 * time.Millisecond),
	}
	why := p.Why(&net.OpError{Op: "dial", Err: timeoutErr{}}, 4*time.Second)
	want := "www.gstatic.com → 142.250.74.3 (0.0 s); connecting to 142.250.74.3:443: no answer within 4 s"
	if why != want {
		t.Errorf("why = %q\nwant  %q", why, want)
	}

	p = &Trace{host: "www.gstatic.com", dnsStart: t0}
	if why := p.Why(timeoutErr{}, 4*time.Second); why != "looking up www.gstatic.com: no answer within 4 s" {
		t.Errorf("a lookup that never returned: why = %q", why)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string { return "i/o timeout" }

func (timeoutErr) Timeout() bool { return true }

func (timeoutErr) Temporary() bool { return true }

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestDNSAnswerParsing(t *testing.T) {
	q, err := QueryA("a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ans := append([]byte(nil), q...)
	ans[2] |= 0x80
	binary.BigEndian.PutUint16(ans[6:], 2)
	// a CNAME first (skipped), then the address
	ans = append(ans, 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c)
	ans = append(ans, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
	ips, err := AnswersA(ans)
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" {
		t.Fatalf("%v %v", ips, err)
	}
	if _, err := AnswersA(ans[:20]); err == nil {
		t.Fatal("a truncated answer parsed")
	}
	if _, err := QueryA("bad..name"); err == nil {
		t.Fatal("an empty label was accepted")
	}
}
