package main

import (
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	"vair/helper/api"
)

func TestTheHelperLooksTheNextServerUp(t *testing.T) {
	exists := true
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		ans := append([]byte(nil), q...)
		ans[2] |= 0x80
		if exists {
			binary.BigEndian.PutUint16(ans[6:], 1)
			ans = append(ans, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7)
		} else {
			ans[3] = (ans[3] &^ 0x0f) | 3 // NXDOMAIN
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(ans)
	}))
	defer doh.Close()
	oldURL, oldClient := lookupURL, lookupClient
	t.Cleanup(func() { lookupURL, lookupClient = oldURL, oldClient })
	lookupURL, lookupClient = func(string) string { return doh.URL }, doh.Client()

	srv := &server{tunnel: &tunnel{}}
	ask := func(name string, servers ...string) *api.Response {
		return srv.lookup(&api.Request{ID: 5, Op: api.OpLookup, Name: name, ServerIPs: servers})
	}
	if r := ask("vpn.example.test", "192.0.2.53"); r.ID != 5 || !r.OK || strings.Join(r.Addresses, " ") != "198.51.100.7" {
		t.Errorf("got %+v", r)
	}
	exists = false
	if r := ask("gone.example.test", "192.0.2.53"); !r.OK || !r.NoSuchHost || len(r.Addresses) != 0 {
		t.Errorf("a name that does not exist: %+v", r)
	}
	for _, r := range []*api.Response{
		ask("vpn.example.test"),
		ask("vpn.example.test", "dns.example.test"),
		ask("vpn.example.test", "192.0.2.53", "192.0.2.54"),
		ask("", "192.0.2.53"),
		ask(strings.Repeat("a.", 130)+"test", "192.0.2.53"),
	} {
		if r.OK || r.Error == "" {
			t.Errorf("accepted: %+v", r)
		}
	}
	srv.tunnel.cmd = &exec.Cmd{}
	if r := ask("vpn.example.test", "192.0.2.53"); r.OK || r.Error == "" {
		t.Errorf("asked outside a tunnel that is up: %+v", r)
	}
}
