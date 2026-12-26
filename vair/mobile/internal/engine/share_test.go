package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vair/mobile/internal/phone"
	"vair/mobile/internal/server"
	"vair/mobile/internal/settings"
	"vair/mobile/internal/testworld"

	mDNS "github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

// What the server of these tests sees as sites is this machine.
const (
	aSite   = "203.0.113.9"
	itsName = "site.example.com"
	inside  = "inside.example.com" // a name that leads to the phone itself
)

// names answers for the two names above, and returns the resolver as a setting.
func names(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mDNS.Server{PacketConn: pc, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, q *mDNS.Msg) {
		a := new(mDNS.Msg).SetReply(q)
		if at := map[string]string{itsName + ".": aSite, inside + ".": "127.0.0.1"}[q.Question[0].Name]; at != "" && q.Question[0].Qtype == mDNS.TypeA {
			rr, _ := mDNS.NewRR(q.Question[0].Name + " 60 IN A " + at)
			a.Answer = append(a.Answer, rr)
		}
		_ = w.WriteMsg(a)
	})}
	go func() { _ = s.ActivateAndServe() }()
	t.Cleanup(func() { _ = s.Shutdown() })
	return fmt.Sprintf("udp://203.0.113.53:%d", pc.LocalAddr().(*net.UDPAddr).Port)
}

// sharing is a connection that is shared at a port of this machine.
func sharing(t *testing.T, open bool) (r *Running, app *testworld.Phone, port int) {
	near := phone.Near
	phone.Near = func(a netip.Addr) bool { return near(a) || a.IsLoopback() }
	t.Cleanup(func() { phone.Near = near })
	w := testworld.Server{Addr: "127.0.0.1", Shadowsocks: testworld.FreePort(t), Name: echoName, IP: "127.0.0.1", Here: "203.0.113.0/24"}
	w.Run(t)
	n, err := server.Parse(w.ShadowsocksLink("test"))
	if err != nil {
		t.Fatal(err)
	}
	p, app := testPhone(t)
	app.Locals = `["127.0.0.1","10.0.0.1x"]`
	if _, err := p.LocalAddresses(); err == nil {
		t.Error("nonsense for an address")
	}
	app.Locals = `["127.0.0.1"]`
	port = testworld.FreePort(t)
	wish := Wish{Settings: settings.Settings{TunnelDNS: names(t), Share: settings.Share{On: true, Port: port, Open: open, Pass: "secret"}}.Full()}
	box, xray, err := configs(n, wish, false)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(box, &c); err != nil {
		t.Fatal(err)
	}
	c["inbounds"] = c["inbounds"].([]any)[1:] // without the tunnel
	box, _ = json.Marshal(c)
	tun := wish.Tunnel()
	if r, err = startWith(p, box, xray, &tun, NewNames(), reasons(box, wish.Settings)...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r, app, port
}

// visit asks for a page through a proxy.
func visit(proxy, page string) (status int, err error) {
	at, err := url.Parse(proxy)
	if err != nil {
		return 0, err
	}
	tr := &http.Transport{Proxy: http.ProxyURL(at)}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(page)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

// Another device gets out through the phone, and only out: neither to the phone
// itself nor to its network, whatever name leads there.
func TestTheOtherDevicesGetOut(t *testing.T) {
	r, app, port := sharing(t, false)
	if at, problem := r.Shared(); len(at) != 1 || at[0] != "127.0.0.1" || problem != "" {
		t.Fatalf("%v %q", at, problem)
	}
	page := testworld.PageAt(t, "127.0.0.1", testworld.FreePort(t), 204)
	for _, kind := range []string{"http", "socks5"} {
		in := fmt.Sprintf("%s://vair:secret@127.0.0.1:%d", kind, port)
		for _, host := range []string{aSite, itsName} {
			if status, err := visit(in, fmt.Sprintf("http://%s:%d/", host, page)); status != 204 {
				t.Errorf("%s, %s: %d %v", kind, host, status, err)
			}
		}
		for _, host := range []string{"127.0.0.1", inside, "192.168.0.1", "172.19.0.2", "[::1]"} {
			if status, err := visit(in, fmt.Sprintf("http://%s:%d/", host, page)); status == 204 {
				t.Errorf("%s: %s is open: %v", kind, host, err)
			}
		}
		for _, who := range []string{"", "vair:wrong@", "other:secret@", "vair@"} {
			if status, _ := visit(fmt.Sprintf("%s://%s127.0.0.1:%d", kind, who, port), fmt.Sprintf("http://%s:%d/", aSite, page)); status == 204 {
				t.Errorf("%s lets %q in", kind, who)
			}
		}
	}
	app.Mu.Lock()
	log := strings.Join(app.Lines, "\n")
	app.Lines = nil
	app.Mu.Unlock()
	if strings.Contains(log, "secret") || strings.Contains(log, "wrong") || strings.Contains(log, "example.com") {
		t.Errorf("the log has it: %s", log)
	}

	// The phone is in no network with others any more.
	app.Mu.Lock()
	app.Locals = ""
	app.Mu.Unlock()
	current.Load().SetNetwork(phone.Network{ID: 2, Name: "rmnet0", Index: 9})
	for range 100 {
		if at, _ := r.Shared(); len(at) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
		_ = c.Close()
		t.Error("it still listens")
	}
}

func TestUDPOfAnotherDevice(t *testing.T) {
	_, app, port := sharing(t, true)
	echo := testworld.Echo(t)
	before := app.Protected.Load()
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(port)), socks.Version5, "", "")
	c, err := client.ListenPacket(context.Background(), M.ParseSocksaddrHostPort(aSite, uint16(echo)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	answered := func(host string) bool {
		to := M.ParseSocksaddrHostPort(host, uint16(echo))
		if _, err := c.WriteTo([]byte("hello"), to); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := c.ReadFrom(make([]byte, 100))
		return err == nil && n == 5
	}
	if !answered(aSite) {
		t.Error("no way out")
	}
	if app.Protected.Load() == before {
		t.Error("the socket for the device is not kept out of the tunnel")
	}
	if answered("127.0.0.1") {
		t.Error("the phone itself is open")
	}
	if !answered(aSite) {
		t.Error("no way out after that")
	}
}

// The connections are shown with what is known of them, and forgotten.
func TestTheConnectionsAreListed(t *testing.T) {
	r, app, port := sharing(t, true)
	echo := testworld.Echo(t)
	open := func(to string) net.Conn {
		t.Helper()
		c, err := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(port)), socks.Version5, "", "").
			DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort(to, uint16(echo)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := open(itsName)
	all := r.Connections()
	for range 100 { // the bytes are counted after they have come
		if len(all) != 1 || all[0].Down > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
		all = r.Connections()
	}
	if len(all) != 1 || all[0].Name != itsName || all[0].Direct || !all[0].Device || all[0].Reason != ByRest || all[0].Up != 5 || all[0].Down != 5 || !all[0].Ended.IsZero() {
		t.Fatalf("%+v", all)
	}
	gone := func(n int) {
		t.Helper()
		for range 100 {
			if len(r.Connections()) == n {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Errorf("%+v", r.Connections())
	}
	_ = first.Close()
	gone(0) // nobody looks
	r.Watch(true)
	_ = open(aSite).Close()
	for range 500 {
		if all := r.Connections(); len(all) == 1 && !all[0].Ended.IsZero() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if all := r.Connections(); len(all) != 1 || all[0].Ended.IsZero() || all[0].To.String() != fmt.Sprintf("%s:%d", aSite, echo) {
		t.Errorf("%+v", all)
	}
	r.Watch(false)
	gone(0)
	app.Mu.Lock()
	defer app.Mu.Unlock()
	if len(app.Owners) != 0 {
		t.Errorf("asked whose a device's connection is: %v", app.Owners)
	}
}

// Each rule of every mode has its reason.
func TestWhyAConnectionGoesItsWay(t *testing.T) {
	for _, w := range wishes(t) {
		n, err := server.Parse(links["ss"])
		if err != nil {
			t.Fatal(err)
		}
		box, _, err := configs(n, w, true)
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			Route struct{ Rules []map[string]any }
		}
		if err := json.Unmarshal(box, &c); err != nil {
			t.Fatal(err)
		}
		for i, why := range reasons(box, w.Settings) {
			r := c.Route.Rules[i]
			if r["outbound"] == nil {
				continue
			}
			text, _ := json.Marshal(r)
			want := ByMode
			switch {
			case strings.Contains(string(text), `"domain":["www.gstatic.com"]`):
				want = ByCheck
			case strings.Contains(string(text), "ip_is_private"):
				want = ByLAN
			case strings.Contains(string(text), ".example"), strings.Contains(string(text), "198.51.100"):
				want = ByUser
			}
			if why != want {
				t.Errorf("%v: %.200s: %s, not %s", w, text, why, want)
			}
		}
	}
}

// refusing is a listener that has no descriptors left at first.
type refusing struct {
	net.Listener
	times atomic.Int32
}

func (r *refusing) Accept() (net.Conn, error) {
	if r.times.Add(1) == 1 {
		return nil, errors.New("too many open files")
	}
	return r.Listener.Accept()
}

// Devices that say nothing do not take the phone's memory, and an error with one of
// them does not close the port to the others.
func TestThePortStaysOpen(t *testing.T) {
	near := phone.Near
	phone.Near = func(netip.Addr) bool { return true }
	t.Cleanup(func() { phone.Near = near })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &share{ctx: t.Context()}
	over := make(chan struct{})
	go func() { s.accept(&refusing{Listener: l}); close(over) }()
	waits := func(n int32) bool {
		for range 300 {
			if s.unknown.Load() == n {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}
	var all []net.Conn
	defer func() {
		for _, c := range all {
			_ = c.Close()
		}
		waits(0) // they look at phone.Near
	}()
	for i := range shareUnknown + 1 {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, c)
		if i == 0 && !waits(1) { // the system keeps only so many until they are let in
			t.Fatal("the port is closed after an error")
		}
	}
	last := all[shareUnknown]
	_ = last.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := last.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("one too many: %v", err)
	}
	if !waits(shareUnknown) {
		t.Errorf("%d wait", s.unknown.Load())
	}
	_ = all[0].Close()
	if !waits(shareUnknown - 1) {
		t.Errorf("%d wait after one has gone", s.unknown.Load())
	}
	_ = l.Close()
	select {
	case <-over:
	case <-time.After(3 * time.Second):
		t.Error("it listens on")
	}
}
