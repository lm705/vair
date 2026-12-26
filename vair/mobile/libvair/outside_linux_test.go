package libvair

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/internal/enginecfg"
	"vair/internal/netprobe"
	"vair/mobile/internal/check"
	"vair/mobile/internal/leaks"
	"vair/mobile/internal/lists"
	"vair/mobile/internal/phone"
	"vair/mobile/internal/testworld"

	mDNS "github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// The tunnel as the provider sees it. Two network namespaces stand for the
// phone and the world; between them there is a cable, and tcpdump on the
// world's end of it. What an app of the phone tries to reach is really there to
// be reached, so a connection that goes around the tunnel works, and shows.
//
// It changes the system's network, so it takes root and VAIR_TEST_TUN=1, in a
// virtual machine: go test -c, then run the binary there.

const (
	vpnServer   = "203.0.113.5"
	deadPort    = 8390 // a server that is not there
	site, site6 = "198.51.100.9", "2001:db8:2::9"
	sitePort    = 7000
	controlPort = 7009 // the same site, before there is a tunnel
	pagePort    = 7080 // the page the server is asked for
	panelPort   = 7090 // a subscription
	siteName    = "secret-site.example.com"

	// The same site for an app that has written to another place from the same
	// port: one of these for each case, so the wire says which it was.
	secondPort, secondPorts = 7100, 40

	// A page and a STUN server that say who asks, for the search for leaks.
	seenPort, stunPort = 7081, 7082

	// What a setting may let go around the VPN.
	near, nearName      = "198.51.100.10", "near.example.com"
	barred              = "198.51.100.11"
	russian, russian6   = "77.88.8.8", "2a02:6b8::feed:ff" // two addresses the list of Russia has
	russianName         = "yandex.ru"
	printer, printer6   = "10.9.9.9", "fd00:9::9"
	networksDNS, theLAN = "192.0.2.1", "192.0.2.77"
)

var server = testworld.Server{Addr: vpnServer, Shadowsocks: 8388, Hysteria2: 8389, WireGuard: 8391, Name: siteName, IP: site}

// What may show on the wire.
const (
	before    = "before the tunnel"
	onXray    = "Shadowsocks, on xray"
	onSingbox = "Hysteria2, on sing-box"
	wireguard = "WireGuard, on sing-box"
	dead      = "a dead server"
	bootstrap = "the bootstrap DNS"
	local     = "the local network's DNS"

	directly    = "a site that opens directly"
	directNames = "the name of a site that opens directly"
	theNetwork  = "the local network"
	past6       = "IPv6 around the tunnel"
	aDevice     = "another device of the network, with the phone"

	aSearch = "the search for leaks, let by"
	aProbe  = "a packet of the search that is to be returned"
	nearby  = "a packet of the search to the local network"
)

func sh(line string) error {
	out, err := exec.Command("sh", "-c", line).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", line, err, out)
	}
	return nil
}

// namesOf is who the phone asks for the names it needs around the tunnel.
const namesOf = "9.9.9.9"

// worldNS is the world of the running test. Each has its own, so they may run at
// the same time.
var worldNS string

func TestTheTunnelFromOutside(t *testing.T) {
	fromOutside(t, "vair-a", oneServer, before, onXray, onSingbox, bootstrap, local)
}

func TestASubscriptionFromOutside(t *testing.T) {
	fromOutside(t, "vair-b", aSubscription, before, onXray, onSingbox, dead)
}

func TestWireGuardFromOutside(t *testing.T) {
	fromOutside(t, "vair-c", overWireGuard, before, wireguard)
}

func TestSitesLetPastFromOutside(t *testing.T) {
	fromOutside(t, "vair-d", sitesLetPast, before, onXray, onSingbox, directly, directNames, theNetwork)
}

func TestIPv6AndAClosedNetworkFromOutside(t *testing.T) {
	fromOutside(t, "vair-e", ipv6ThroughTheServer, before, onXray, onSingbox)
}

func TestIPv6LetPastFromOutside(t *testing.T) {
	fromOutside(t, "vair-f", ipv6LetPast, before, onXray, past6)
}

func TestSharingFromOutside(t *testing.T) {
	fromOutside(t, "vair-g", sharedWithOthers, before, onXray, onSingbox, aDevice, directly)
}

func TestOnePortForTwoPlacesFromOutside(t *testing.T) {
	fromOutside(t, "vair-h", onePortForTwoPlaces, before, onXray, onSingbox, wireguard, directly, theNetwork, aDevice)
}

func TestTheSearchForLeaksFromOutside(t *testing.T) {
	fromOutside(t, "vair-i", searchedForLeaks, before, onXray, onSingbox, wireguard, aProbe, nearby)
}

func TestTheSearchFindsLeaksFromOutside(t *testing.T) {
	fromOutside(t, "vair-k", leaksFound, before, onXray, onSingbox, wireguard, aSearch, aProbe, nearby)
}

func TestOneConnectionAfterAnotherFromOutside(t *testing.T) {
	fromOutside(t, "vair-l", oneAfterAnother, before, onXray, onSingbox, wireguard)
}

func TestTheSearchWithIPv6LetPastFromOutside(t *testing.T) {
	fromOutside(t, "vair-j", searchedWithIPv6LetPast, before, onXray, onSingbox, wireguard, aSearch, aProbe, nearby)
}

// standsStill notes how long the machine did not run, which a virtual one may do for
// minutes and say nothing of it. A story that failed then has shown nothing.
func standsStill(t *testing.T) (end func()) {
	const beat = 100 * time.Millisecond
	over, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for last := time.Now(); ; {
			select {
			case <-over:
				return
			default:
				rest(beat)
			}
			if stood := time.Since(last); stood > time.Second {
				t.Logf("the machine stood still for %.1f s", stood.Seconds())
			}
			last = time.Now()
		}
	}()
	return func() { close(over); <-done }
}

// fromOutside runs a story of the phone's with the wire watched. All that is to
// show there has to, and nothing else may.
func fromOutside(t *testing.T, name string, story func(t *testing.T, a *apps), shows ...string) {
	phoneNS := name + "-phone"
	worldNS = name + "-world"
	switch os.Getenv("VAIR_TEST_TUN") {
	case "1":
	case "world":
		theWorld(t)
		return
	case "phone":
		story(t, thePhone(t))
		return
	default:
		t.Skip("changes the network: root and VAIR_TEST_TUN=1, in a virtual machine")
	}
	defer standsStill(t)()
	clean := func() { _ = sh("ip netns del " + phoneNS + "; ip netns del " + worldNS) }
	clean()
	defer clean()
	p, w := "ip -n "+phoneNS+" ", "ip -n "+worldNS+" "
	for _, line := range []string{
		"ip netns add " + phoneNS, "ip netns add " + worldNS,
		"ip link add vt0 netns " + phoneNS + " type veth peer name vt1 netns " + worldNS,
		p + "link set lo up", w + "link set lo up", p + "link set vt0 up", w + "link set vt1 up",
		p + "addr add 192.0.2.10/24 dev vt0", w + "addr add 192.0.2.1/24 dev vt1",
		p + "addr add 2001:db8:1::10/64 dev vt0 nodad", w + "addr add 2001:db8:1::1/64 dev vt1 nodad",
		p + "route add default via 192.0.2.1 metric 1000", p + "-6 route add default via 2001:db8:1::1 metric 2000",
		w + "addr add " + vpnServer + "/32 dev lo", w + "addr add " + site + "/32 dev lo", w + "addr add " + site6 + "/128 dev lo nodad",
		w + "route add unreachable default metric 4000",
		w + "addr add " + near + "/32 dev lo", w + "addr add " + barred + "/32 dev lo", w + "addr add " + printer + "/32 dev lo",
		w + "addr add " + printer6 + "/128 dev lo nodad",
		w + "addr add " + theLAN + "/24 dev vt1",
		w + "addr add " + russian + "/32 dev lo", w + "addr add " + russian6 + "/128 dev lo nodad",
	} {
		if err := sh(line); err != nil {
			t.Fatal(err)
		}
	}
	in := func(ns, role string) *exec.Cmd {
		self, _ := os.Executable()
		c := exec.Command("ip", "netns", "exec", ns, self, "-test.run=^"+t.Name()+"$", "-test.v")
		c.Env = append(os.Environ(), "VAIR_TEST_TUN="+role)
		return c
	}
	var wire bytes.Buffer
	dump := exec.Command("ip", "netns", "exec", worldNS, "tcpdump", "-nn", "-t", "-l", "-i", "vt1")
	dump.Stdout = &wire
	world := in(worldNS, "world")
	var worldOut bytes.Buffer
	world.Stdout, world.Stderr = &worldOut, &worldOut
	if _, err := world.StdinPipe(); err != nil { // it lives for as long as this is open
		t.Fatal(err)
	}
	for _, c := range []*exec.Cmd{dump, world} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(1500 * time.Millisecond)
	teller := in(phoneNS, "phone")
	teller.Stdout, teller.Stderr = os.Stdout, os.Stderr // as it goes
	err := teller.Run()
	time.Sleep(500 * time.Millisecond)
	_ = dump.Process.Signal(os.Interrupt)
	_ = dump.Wait()
	_ = world.Process.Kill()
	_ = world.Wait()
	if err != nil {
		t.Errorf("the phone: %v\nthe world:\n%s", err, worldOut.String())
	}

	seen := map[string]int{}
	at := func(addr string, port int) string { return fmt.Sprintf("%s.%d", addr, port) }
	for _, line := range strings.Split(strings.TrimSpace(wire.String()), "\n") {
		switch {
		case strings.HasPrefix(line, "ARP"), strings.Contains(line, "ICMP6"):
			// the cable's own
		case strings.Contains(line, at(site, controlPort)):
			seen[before]++
		case strings.Contains(line, at(vpnServer, server.Shadowsocks)):
			seen[onXray]++
		case strings.Contains(line, at(vpnServer, server.Hysteria2)),
			// The system's word to the server that a port of ours is closed.
			strings.Contains(line, "192.0.2.10 > "+vpnServer+": ICMP 192.0.2.10 udp port"),
			strings.Contains(line, "192.0.2.10 > 192.0.2.1: ICMP 192.0.2.10 udp port"):
			seen[onSingbox]++
		case strings.Contains(line, at(vpnServer, server.WireGuard)),
			// It listens on every address of its machine and answers from the
			// nearest, and the phone follows it there, as WireGuard does.
			strings.Contains(line, at("192.0.2.1", server.WireGuard)):
			seen[wireguard]++
		case strings.Contains(line, at(vpnServer, deadPort)):
			seen[dead]++
		case strings.Contains(line, namesOf+".443"), strings.Contains(line, "ICMP") && strings.Contains(line, namesOf):
			seen[bootstrap]++
		case strings.Contains(line, networksDNS+".53 >"):
			// an answer; what was asked is another line
		case strings.Contains(line, networksDNS+".53:") && strings.Contains(line, "printer.lan"):
			seen[local]++
		case strings.Contains(line, networksDNS+".53:") && (strings.Contains(line, nearName) || strings.Contains(line, russianName)):
			seen[directNames]++
		case strings.Contains(line, at(theLAN, 0)[:len(theLAN)+1]) && strings.Contains(line, "192.0.2.10."):
			seen[aDevice]++
		case strings.Contains(line, at(near, seenPort)), strings.Contains(line, at(near, stunPort)),
			strings.Contains(line, at(site6, seenPort)), strings.Contains(line, ".invalid"):
			seen[aSearch]++
		case strings.Contains(line, "192.0.2.10.") && strings.Contains(line, "> 1.1.1.1.33434: UDP, length 16"),
			strings.Contains(line, "2001:db8:1::10.") && strings.Contains(line, "> 2606:4700:4700::1111.33434: UDP, length 16"),
			strings.Contains(line, "> 192.0.2.10: ICMP") && strings.Contains(line, "1.1.1.1"),
			strings.Contains(line, "> 192.0.2.10: ICMP time exceeded in-transit"):
			seen[aProbe]++
		case strings.Contains(line, "> "+printer+".9: UDP, length 1"), strings.Contains(line, "ICMP "+printer+" udp port 9 unreachable"):
			seen[nearby]++
		case strings.Contains(line, at(near, sitePort)), strings.Contains(line, at(russian, sitePort)):
			seen[directly]++
		case strings.Contains(line, at(printer, sitePort)), strings.Contains(line, at(printer6, sitePort)):
			seen[theNetwork]++
		case strings.Contains(line, at(site6, sitePort)):
			seen[past6]++
		default:
			t.Errorf("on the wire: %s", line)
		}
		if strings.Contains(line, "secret-site") {
			t.Errorf("the site's name on the wire: %s", line)
		}
	}
	t.Logf("packets on the wire: %v", seen)
	for _, what := range shows {
		if seen[what] == 0 {
			t.Errorf("the capture did not see %s", what)
		}
		delete(seen, what)
	}
	if len(seen) > 0 {
		t.Errorf("not of this story: %v", seen)
	}
}

var nobody = testworld.Server{Addr: vpnServer, Shadowsocks: deadPort}

// theWorld is the VPN server, the site, a subscription on it and the network's
// own resolver.
func theWorld(t *testing.T) {
	server.Run(t)
	for _, a := range []string{near, barred, printer, printer6, russian, russian6} {
		testworld.EchoAt(t, a, sitePort)
	}
	for _, a := range []string{site, site6} {
		testworld.EchoAt(t, a, sitePort)
		for i := range secondPorts {
			testworld.EchoAt(t, a, secondPort+i)
		}
		testworld.PageAt(t, a, pagePort, 204)
	}
	panel, err := net.Listen("tcp", net.JoinHostPort(site, fmt.Sprint(panelPort)))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = http.Serve(panel, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/sub/more" {
				fmt.Fprintln(w, nobody.Hysteria2Link("dead too"))
				return
			}
			fmt.Fprintf(w, "#profile-title: Panel\n%s\n%s\n%s\n", nobody.ShadowsocksLink("dead"), server.ShadowsocksLink("xray"), server.Hysteria2Link("sing-box"))
		}))
	}()
	u, err := net.ListenPacket("udp", networksDNS+":53")
	if err != nil {
		t.Fatal(err)
	}
	go answerDNS(u)
	for _, a := range []string{near, site6} {
		testworld.SeenAt(t, net.JoinHostPort(a, fmt.Sprint(seenPort)), nil)
	}
	testworld.STUNAt(t, net.JoinHostPort(near, fmt.Sprint(stunPort)), false)
	testworld.EchoAt(t, site, controlPort) // the last: the phone waits for it
	// Until the story is over, and not for a time: a machine that stands still would
	// use it up, and Vair would look for servers that are gone.
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// realPhone is the app's side: a tunnel of the kernel's, and sockets kept out
// of it by the interface they are tied to.
type realPhone struct {
	testworld.Phone
	fd   int
	spec string
}

func (p *realPhone) Protect(fd int32) bool {
	p.Phone.Protect(fd)
	return unix.BindToDevice(int(fd), "vt0") == nil
}

func (p *realPhone) Networks() (string, error) {
	i, err := net.InterfaceByName("vt0")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`[{"name":"vt0","index":%d,"mtu":1500,"type":"wifi","addresses":["192.0.2.10/24","2001:db8:1::10/64"],"dns":["192.0.2.1"],"gateways":["%s"]}]`, i.Index, printer), nil
}

func (p *realPhone) LocalAddresses() (string, error) { return `["192.0.2.10"]`, nil }

func (p *realPhone) OpenTun(text string) (int32, error) {
	p.Mu.Lock()
	defer p.Mu.Unlock()
	p.Tuns = append(p.Tuns, text)
	if p.spec != "" {
		if p.spec != text {
			return 0, errors.New("another tunnel")
		}
		return int32(p.fd), nil
	}
	var spec phone.Tun
	if err := json.Unmarshal([]byte(text), &spec); err != nil {
		return 0, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	ifr, _ := unix.NewIfreq("vt-tun")
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		return 0, err
	}
	lines := []string{fmt.Sprintf("ip link set vt-tun mtu %d up", spec.MTU)}
	for _, a := range spec.Addresses {
		lines = append(lines, fmt.Sprintf("ip addr add %s dev vt-tun $(echo %s | grep -q : && echo nodad)", a, a))
	}
	for _, r := range spec.Routes {
		lines = append(lines, fmt.Sprintf("ip route add %s dev vt-tun metric 1", r))
	}
	for _, line := range lines {
		if err := sh(line); err != nil {
			return 0, err
		}
	}
	p.fd, p.spec = fd, text
	return int32(fd), nil
}

// apps are Vair and the other apps of the phone.
type apps struct {
	*testing.T
	vair  *Vair
	phone *realPhone
	wlan  int32
	seen  int // of the states the app was told of
}

func thePhone(t *testing.T) *apps {
	a := &apps{T: t, phone: &realPhone{}}
	for looks := 0; ; looks++ {
		err := a.get(site, controlPort)
		if err == nil {
			break
		}
		if looks > 100 {
			t.Fatal("before the tunnel: ", err)
		}
		rest(200 * time.Millisecond)
	}
	// By address: a name here would be looked up for real, and not get a
	// placeholder.
	check.Pages = []string{fmt.Sprintf("http://%s:%d/generate_204", site, pagePort)}
	var err error
	if a.vair, err = Open(t.TempDir(), "0", a.phone); err != nil {
		t.Fatal(err)
	}
	i, err := net.InterfaceByName("vt0")
	if err != nil {
		t.Fatal(err)
	}
	a.wlan = int32(i.Index)
	a.vair.NetworkChanged(1, "vt0", a.wlan)
	return a
}

// get is an app's connection: by address, or by the name the tunnel's DNS knows.
func (*apps) get(addr string, port int) error {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(addr, fmt.Sprint(port)), 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	want := bytes.Repeat([]byte("0123456789abcdef"), 1<<15)
	go func() { _, _ = c.Write(want) }()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("not what was sent")
	}
	return nil
}

func (*apps) packet(addr string, port int) error {
	c, err := net.Dial("udp", net.JoinHostPort(addr, fmt.Sprint(port)))
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		return err
	}
	b := make([]byte, 100)
	n, err := c.Read(b)
	if err == nil && string(b[:n]) != "hello" {
		err = errors.New("not what was sent")
	}
	return err
}

// fromOnePort sends a packet to each address in turn, all from one port of the
// phone's, and says which of them answered.
func (a *apps) fromOnePort(to ...string) (answered []bool) {
	a.Helper()
	c, err := net.ListenUDP("udp", nil)
	if err != nil {
		a.Error(err) // and not Fatal: it is also called beside the story
		return nil
	}
	defer c.Close()
	b := make([]byte, 100)
	for _, t := range to {
		said := []byte("to " + t)
		_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		_, err := c.WriteToUDPAddrPort(said, netip.MustParseAddrPort(t))
		for err == nil {
			var n int
			if n, _, err = c.ReadFromUDPAddrPort(b); err == nil && bytes.Equal(b[:n], said) {
				break
			}
		}
		answered = append(answered, err == nil)
	}
	return answered
}

func (*apps) lookup(server, network, name string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// With the dot: a computer would add an ending of its network's to it.
	return netprobe.PlainResolver(net.JoinHostPort(server, "53")).LookupIP(ctx, network, name+".")
}

func (a *apps) must(what string, err error) {
	if err != nil {
		a.Errorf("%s: %v", what, err)
	}
}

func (a *apps) mustNot(what string, err error) {
	if err == nil {
		a.Errorf("%s: went through", what)
	}
}

// blocked: nothing gets out.
func (a *apps) blocked(when string) {
	var all sync.WaitGroup
	all.Go(func() { a.mustNot(when+": TCP", a.get(site, sitePort)) })
	all.Go(func() { a.mustNot(when+": TCP over IPv6", a.get(site6, sitePort)) })
	all.Go(func() { a.mustNot(when+": UDP", a.packet(site, sitePort)) })
	all.Go(func() {
		_, err := a.lookup("192.0.2.200", "ip4", siteName)
		a.mustNot(when+": DNS", err)
	})
	all.Wait()
}

// works: everything an app does goes through the server.
func (a *apps) works(when string) {
	a.must(when+": TCP by address", a.get(site, sitePort))
	a.must(when+": UDP by address", a.packet(site, sitePort))
	// The tunnel's resolver, and one an app has of its own.
	for _, server := range []string{"172.19.0.2", "8.8.8.8"} {
		ips, err := a.lookup(server, "ip4", siteName)
		if err != nil || !netip.MustParsePrefix("198.18.0.0/15").Contains(netip.MustParseAddr(ips[0].String())) {
			a.Errorf("%s: %s says %v %v", when, server, ips, err)
			continue
		}
		a.must(when+": TCP by name", a.get(ips[0].String(), sitePort))
		a.must(when+": UDP by name", a.packet(ips[0].String(), sitePort))
	}
}

// soon is long for a connection, and not for a virtual machine that stands still.
const soon = 20 * time.Second

// rest has the kernel wake us. A virtual machine that stands still has no timer
// interrupts, but its processors go on: what computes, goes on too, and Go wakes its
// own sleepers by the clock then, though nothing comes over the network.
func rest(d time.Duration) {
	left := unix.NsecToTimespec(int64(d))
	for unix.Nanosleep(&left, &left) == unix.EINTR {
	}
}

// state waits for a state the app is to be told of after the ones seen, and
// returns the server it is about. It counts its looks and not the time: while the
// virtual machine stands still, the servers do too.
func (a *apps) state(want string, within time.Duration) (server string) {
	a.Helper()
	const look = 50 * time.Millisecond
	began := time.Now()
	for looks := 0; ; looks++ {
		a.phone.Mu.Lock()
		news := a.phone.States[a.seen:]
		a.phone.Mu.Unlock()
		for i, s := range news {
			if name, about, _ := strings.Cut(s, " "); name == want {
				a.seen += i + 1
				a.Logf("%s after %.1f s: %s", want, time.Since(began).Seconds(), strings.Join(news[:i+1], ", "))
				server, _, _ = strings.Cut(strings.TrimPrefix(about, "["), "]")
				return server
			}
		}
		if looks > int(within/look) {
			var all strings.Builder
			_ = pprof.Lookup("goroutine").WriteTo(&all, 1)
			a.Logf("what it is waiting for: %s", all.String())
			a.theLog()
			a.Fatalf("not %s in %v: %v", want, within, news) // the rest would be a state behind
		}
		rest(look)
	}
}

// connect adds a server, chooses it and connects.
func (a *apps) connect(link string) {
	a.Helper()
	if _, err := a.vair.Add(link); err != nil {
		a.Fatal(err)
	}
	if err := a.vair.Choose(Own, lists.Read(link).Key); err != nil {
		a.Fatal(err)
	}
	a.vair.Connect()
}

// world changes the firewall of the world: a server falls silent, and nobody says
// so.
func (a *apps) world(rule string) {
	a.must(rule, sh("ip netns exec "+worldNS+" nft '"+rule+"'"))
}

const silent = "add table ip vt; add chain ip vt in { type filter hook input priority 0; }; add rule ip vt in ip daddr " + vpnServer

// theLog has no site in it.
func (a *apps) theLog() {
	if a.phone.Protected.Load() == 0 {
		a.Error("no socket was protected")
	}
	if log := strings.Join(a.phone.Lines, "\n"); strings.Contains(log, "secret-site") && !strings.Contains(log, "http://secret-site") {
		a.Errorf("the log names a site visited:\n%s", log)
	} else {
		a.Logf("the log:\n%s", log)
	}
}

// oneServer: a server chosen by hand, on either engine, as it comes and goes.
func oneServer(t *testing.T, a *apps) {
	link := server.ShadowsocksLink("test")
	a.connect(link)
	a.state(StateConnected, soon)
	a.works("connected")
	a.mustNot("IPv6", a.get(site6, sitePort))
	a.mustNot("DNS over TLS to the tunnel", a.get("172.19.0.2", 853))
	if ips, err := a.lookup("172.19.0.2", "ip6", siteName); err == nil {
		t.Errorf("an IPv6 address: %v", ips)
	}
	// Names with no placeholder: the clock's, and a reverse lookup.
	_, _ = a.lookup("172.19.0.2", "ip4", "time.google.com")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _ = netprobe.PlainResolver("172.19.0.2:53").LookupAddr(ctx, site)
	cancel()
	if ips, err := a.lookup("172.19.0.2", "ip4", "printer.lan"); err != nil || ips[0].String() != theLAN {
		t.Errorf("a name of the local network: %v %v", ips, err)
	}

	a.vair.NetworkChanged(2, "vt0", a.wlan) // another Wi-Fi
	a.state(StateConnected, soon)
	a.works("on another network")

	// The server falls silent. The site is still there to be reached around the
	// tunnel.
	a.world(silent + " drop")
	a.mustNot("a silent server", a.get(site, sitePort))
	a.state(StateConnecting, 40*time.Second)
	a.state(StateSilent, 15*time.Second)
	a.blocked("between the attempts")
	a.world("delete table ip vt")
	a.vair.Wake()
	a.state(StateConnected, 25*time.Second)
	a.works("the server is back")

	a.vair.Disconnect() // the app still holds the tunnel
	a.blocked("without an engine")

	a.connect("ss://YWVzLTI1Ni1nY206c2VjcmV0@vpn.example.com:443#test")
	a.state(StateFailed, 15*time.Second)
	a.blocked("a server whose name nobody knows")

	a.connect(link)
	a.state(StateConnected, soon)
	a.works("connected again")

	// The other engine, straight after the first one: the tunnel stays.
	a.connect(server.Hysteria2Link("test"))
	a.state(StateConnected, soon)
	a.works("over Hysteria2")
	a.mustNot("over Hysteria2: IPv6", a.get(site6, sitePort))
	a.vair.NetworkChanged(3, "vt0", a.wlan)
	a.state(StateConnected, soon)
	a.works("over Hysteria2 on another network")
	a.vair.Disconnect()
	a.blocked("without the other engine")

	if len(a.phone.Tuns) < 4 {
		t.Errorf("%d tunnels asked for", len(a.phone.Tuns))
	}
	a.theLog()
}

// set changes the settings, and has the connection made again with them.
func (a *apps) set(settings, link string) {
	a.Helper()
	if err := a.vair.Set(settings); err != nil {
		a.Fatal(err)
	}
	a.connect(link)
	a.state(StateConnected, soon)
}

// sitesLetPast: what the user lets go directly does, and shows; the rest does
// not. IPv6 is refused to all of it, whatever else is said of a site.
func sitesLetPast(t *testing.T, a *apps) {
	byName := func(when, name, address string) {
		t.Helper()
		if ips, err := a.lookup("172.19.0.2", "ip4", name); err != nil || ips[0].String() != address {
			t.Errorf("%s: %s is %v %v", when, name, ips, err)
		}
		if ips, err := a.lookup("172.19.0.2", "ip6", name); err == nil {
			t.Errorf("%s: %s has an IPv6 address: %v", when, name, ips)
		}
	}
	for engine, link := range map[string]string{"xray": server.ShadowsocksLink("test"), "sing-box": server.Hysteria2Link("test")} {
		a.set(`{"mode":"bypass_countries","countries":["ru"],"directDns":"system",
			"block":["`+barred+`"],"direct":["`+near+`","`+nearName+`","`+barred+`","`+site6+`"]}`, link)
		when := "a country, " + engine
		a.works(when)
		a.must(when+": a site of the list", a.get(near, sitePort))
		a.must(when+": UDP to it", a.packet(near, sitePort))
		a.must(when+": a site of the country", a.get(russian, sitePort))
		a.must(when+": the local network", a.get(printer, sitePort))
		byName(when, nearName, near)
		byName(when, russianName, russian)
		a.mustNot(when+": a blocked site", a.get(barred, sitePort))
		a.mustNot(when+": IPv6 of the country", a.get(russian6, sitePort))
		a.mustNot(when+": IPv6 of a site of the list", a.get(site6, sitePort))

		a.set(`{"mode":"only_selected","directDns":"system","proxy":["`+site+`","`+siteName+`"]}`, link)
		when = "selected sites, " + engine
		a.must(when+": one of them", a.get(site, sitePort))
		a.must(when+": UDP to it", a.packet(site, sitePort))
		a.must(when+": another site", a.get(near, sitePort))
		byName(when, nearName, near)
		a.mustNot(when+": IPv6", a.get(site6, sitePort))
		// It is asked of a server that this world does not have, through the VPN:
		// what counts is that the name does not show.
		_, _ = a.lookup("172.19.0.2", "ip4", siteName)
	}
	a.vair.Disconnect()
	for what, address := range map[string]string{"a site let past": near, "the country's": russian, "the local network": printer} {
		a.mustNot("without an engine: "+what, a.get(address, sitePort))
	}
	a.theLog()
}

// ipv6ThroughTheServer, and the local network closed: nothing but the server
// shows, not even for what else would open directly.
func ipv6ThroughTheServer(t *testing.T, a *apps) {
	for engine, link := range map[string]string{"xray": server.ShadowsocksLink("test"), "sing-box": server.Hysteria2Link("test")} {
		a.set(`{"ipv6":"tunnel","closeLan":true,"directDns":"system","direct":["`+printer+`","printer.lan"]}`, link)
		a.works(engine)
		a.must(engine+": IPv6", a.get(site6, sitePort))
		a.must(engine+": UDP over IPv6", a.packet(site6, sitePort))
		if ips, err := a.lookup("172.19.0.2", "ip6", siteName); err != nil || !netip.MustParsePrefix(enginecfg.IPv6FakeRange).Contains(netip.MustParseAddr(ips[0].String())) {
			t.Errorf("%s: an IPv6 placeholder: %v %v", engine, ips, err)
		} else {
			a.must(engine+": IPv6 by name", a.get(ips[0].String(), sitePort))
		}
		a.mustNot(engine+": the closed network", a.get(printer, sitePort))
		if ips, err := a.lookup("172.19.0.2", "ip4", "printer.lan"); err == nil {
			t.Errorf("%s: a name of the closed network: %v", engine, ips)
		}
	}
	a.vair.Disconnect()
	a.blocked("without an engine")
	a.theLog()
}

// ipv6LetPast: IPv6 goes by the tunnel, and IPv4 does not.
func ipv6LetPast(t *testing.T, a *apps) {
	a.set(`{"ipv6":"direct"}`, server.ShadowsocksLink("test"))
	a.works("connected")
	a.must("IPv6", a.get(site6, sitePort))
	a.vair.Disconnect()
	a.mustNot("without an engine: IPv4", a.get(site, sitePort))
	a.must("without an engine: IPv6, as the window says", a.get(site6, sitePort))
	a.theLog()
}

// overWireGuard: by address only, since a name goes to a resolver out there, and
// this world has none.
func sharedWithOthers(t *testing.T, a *apps) {
	private := phone.Near
	phone.Near = func(a netip.Addr) bool { return private(a) || netip.MustParsePrefix("192.0.2.0/24").Contains(a) }
	// from is a connection of a device that is on the phone's Wi-Fi.
	from := func(proxy, address string) error {
		return sh(fmt.Sprintf("ip netns exec %s curl -sf -m 5 --interface %s -x %s http://%s/generate_204", worldNS, theLAN, proxy, address))
	}
	page := func(host string) string { return fmt.Sprintf("%s:%d", host, pagePort) }
	for engine, link := range map[string]string{"xray": server.ShadowsocksLink("test"), "sing-box": server.Hysteria2Link("test")} {
		a.set(`{"share":{"on":true,"port":2080,"pass":"secret"},"direct":["`+near+`"]}`, link)
		a.works(engine)
		if s := a.vair.Sharing(); !strings.Contains(s, `"addresses":["192.0.2.10"]`) {
			t.Errorf("%s: %s", engine, s)
		}
		for _, kind := range []string{"http", "socks5", "socks5h"} {
			in := kind + "://vair:secret@192.0.2.10:2080"
			a.must(engine+", "+kind+": a site", from(in, page(site)))
			a.mustNot(engine+", "+kind+": the phone itself", from(in, "127.0.0.1:2080"))
			a.mustNot(engine+", "+kind+": its network", from(in, page("192.0.2.1")))
			a.mustNot(engine+", "+kind+": no password", from(kind+"://192.0.2.10:2080", page(site)))
			a.mustNot(engine+", "+kind+": another password", from(kind+"://vair:other@192.0.2.10:2080", page(site)))
		}
		// What opens directly on the phone does for the device too.
		a.must(engine+": a site let past", sh(fmt.Sprintf("ip netns exec %s curl -s -m 2 -o /dev/null -w '%%{http_connect}' -p --interface %s -x http://vair:secret@192.0.2.10:2080 http://%s:%d/ | grep -q 200", worldNS, theLAN, near, sitePort)))
		out, err := exec.Command("ss", "-Hltn").Output()
		if err != nil || strings.Count(string(out), ":2080") != 1 || !strings.Contains(string(out), "192.0.2.10:2080") {
			t.Errorf("%s: it listens at %s %v", engine, out, err)
		}

		a.vair.WatchConnections(true)
		a.must(engine+": an app's", a.get(site, sitePort)) // the site is the one the connection is checked with
		a.must(engine+": an app's directly", a.get(near, sitePort))
		all := a.vair.Connections()
		for _, x := range []string{
			fmt.Sprintf(`"network":"tcp","host":"%s","port":%d,"direct":false,"reason":"check","app":10123`, site, sitePort),
			fmt.Sprintf(`"network":"tcp","host":"%s","port":%d,"direct":true,"reason":"user","app":10123`, near, sitePort),
		} {
			if !strings.Contains(all, x) {
				t.Errorf("%s: %s is not among the connections: %s", engine, x, all)
			}
		}
		a.vair.WatchConnections(false)
	}
	a.vair.Disconnect()
	a.mustNot("without an engine: a device", from("http://vair:secret@192.0.2.10:2080", page(site)))
	a.blocked("without an engine")
	a.theLog()
}

func overWireGuard(t *testing.T, a *apps) {
	works := func(when string) {
		a.must(when+": TCP", a.get(site, sitePort))
		a.must(when+": UDP", a.packet(site, sitePort))
		a.mustNot(when+": IPv6", a.get(site6, sitePort))
	}
	a.connect(server.WireGuardLink("test"))
	a.state(StateConnected, 10*time.Second)
	works("connected")
	a.vair.Check(Own, "", false, false, false)
	works("during a test")
	a.vair.NetworkChanged(2, "vt0", a.wlan)
	a.state(StateConnected, 10*time.Second)
	works("on another network")
	a.vair.Disconnect()
	a.blocked("without an engine")
	if s := a.vair.Servers(Own); !strings.Contains(s, `"ms"`) {
		t.Errorf("tested: %s", s)
	}
	a.theLog()
}

// aSubscription: its site is known only to the server, so it can be loaded in no
// other way, and nothing of that shows on the wire. Then the fastest of its
// servers, the other one when the user leaves that out, and the first again when
// the other one dies.
func aSubscription(t *testing.T, a *apps) {
	a.connect(server.ShadowsocksLink("by hand"))
	a.state(StateConnected, soon)
	text, err := a.vair.Add(fmt.Sprintf("http://%s:%d/sub/token", siteName, panelPort))
	if err != nil {
		t.Fatal(err)
	}
	var added struct{ Subscriptions []string }
	if err := json.Unmarshal([]byte(text), &added); err != nil || len(added.Subscriptions) != 1 {
		t.Fatal(text, err)
	}
	id := added.Subscriptions[0]
	until := func(what string, ok func() bool) {
		t.Helper()
		for range 300 {
			if ok() {
				return
			}
			rest(50 * time.Millisecond)
		}
		t.Fatalf("%s: %s %s", what, a.vair.Lists(), a.vair.Servers(id))
	}
	until("loaded", func() bool { return strings.Count(a.vair.Servers(id), `"key"`) == 3 })

	// A test beside the connection, which goes on.
	a.vair.Check(id, "", false, false, false)
	a.works("during a test")
	until("tested", func() bool { return !strings.Contains(a.vair.Lists(), `"testing":true`) })
	if s := a.vair.Servers(id); strings.Count(s, `"ms"`) != 2 || strings.Count(s, `"tested":true`) != 3 {
		t.Errorf("tested: %s", s)
	}

	a.must("the fastest", a.vair.Choose(id, "")) // and it connects to it
	port := map[string]int{"xray": server.Shadowsocks, "sing-box": server.Hysteria2}
	first := a.state(StateConnected, 15*time.Second)
	if port[first] == 0 {
		t.Fatalf("connected to %q", first)
	}
	a.works("the fastest")
	// The user wants another one, and then another again: there are only two that
	// work. What the apps have open ends with the server, and nothing gets past.
	for range 2 {
		a.must("another server", a.vair.SwitchServer())
		next := a.state(StateConnected, 15*time.Second)
		if port[next] == 0 || next == first {
			t.Errorf("switched from %q to %q", first, next)
		}
		a.works("after a switch")
		first = next
	}
	// Another source of the list, and then the user leaves out the server in use.
	a.must("another source", a.vair.AddSource(id, fmt.Sprintf("http://%s:%d/sub/more", siteName, panelPort)))
	until("loaded from both", func() bool { return strings.Count(a.vair.Servers(id), `"key"`) == 4 })
	a.works("with two sources")
	a.must("to leave a server out", a.vair.Exclude(id, true, "name:"+first))
	next := a.state(StateConnected, 15*time.Second)
	if port[next] == 0 || next == first {
		t.Errorf("%q is left out, and it is connected to %q", first, next)
	}
	a.works("after a server was left out")
	a.must("to have them all", a.vair.Exclude(id, true, ""))
	first = next
	a.world(fmt.Sprintf("%s th dport %d drop", silent, port[first]))
	a.mustNot("a silent server", a.get(site, sitePort))
	second := a.state(StateConnected, 60*time.Second)
	if port[second] == 0 || second == first {
		t.Errorf("from %q to %q", first, second)
	}
	a.works("the other server")

	a.world("add rule ip vt in ip daddr " + vpnServer + " drop") // and now none
	a.mustNot("two silent servers", a.get(site, sitePort))
	a.vair.NetworkChanged(2, "vt0", a.wlan) // or it would wait for them for long
	a.state(StateFailed, 30*time.Second)
	a.vair.Refresh(id)
	until("not asked for", func() bool { return strings.Contains(a.vair.Lists(), "not connected") })
	a.blocked("with no server")
	a.vair.Disconnect()
	a.theLog()
}

// answerDNS knows the sites that open directly, with an IPv6 address each, and
// takes every other name for one of the local network.
func answerDNS(u net.PacketConn) {
	known := map[string][2]string{nearName + ".": {near, site6}, russianName + ".": {russian, russian6}}
	b := make([]byte, 1500)
	for {
		n, from, err := u.ReadFrom(b)
		if err != nil {
			return
		}
		q := new(mDNS.Msg)
		if q.Unpack(b[:n]) != nil || len(q.Question) == 0 {
			continue
		}
		a := new(mDNS.Msg)
		a.SetReply(q)
		of := q.Question[0]
		addresses, ok := known[of.Name]
		if !ok {
			addresses[0] = theLAN
		}
		head := mDNS.RR_Header{Name: of.Name, Rrtype: of.Qtype, Class: mDNS.ClassINET, Ttl: 60}
		switch {
		case of.Qtype == mDNS.TypeA:
			a.Answer = append(a.Answer, &mDNS.A{Hdr: head, A: net.ParseIP(addresses[0])})
		case of.Qtype == mDNS.TypeAAAA && ok:
			a.Answer = append(a.Answer, &mDNS.AAAA{Hdr: head, AAAA: net.ParseIP(addresses[1])})
		}
		if out, err := a.Pack(); err == nil {
			_, _ = u.WriteTo(out, from)
		}
	}
}

// deviceOnePort is a device that uses the phone's proxy: it sends a packet to each
// address in turn, all in one conversation (SOCKS5, UDP ASSOCIATE).
const deviceOnePort = `
import socket, sys
me, proxy, port, to = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4:]
c = socket.create_connection((proxy, port), 5, (me, 0))
c.sendall(b"\x05\x01\x00"); assert c.recv(2) == b"\x05\x00"
c.sendall(b"\x05\x03\x00\x01" + bytes(6)); r = c.recv(100); assert r[1] == 0, r
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((me, 0)); u.settimeout(1.5)
for t in to:
    host, p = t.rsplit(":", 1)
    u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(host) + int(p).to_bytes(2, "big") + t.encode(), (proxy, int.from_bytes(r[8:10], "big")))
    try: print(t, u.recv(500).endswith(t.encode()))
    except Exception as e: print(t, e)
`

// onePortForTwoPlaces: an app writes to a place that opens directly, and then from
// the same port to one that does not. Only the first may show.
func onePortForTwoPlaces(t *testing.T, a *apps) {
	private := phone.Near
	phone.Near = func(a netip.Addr) bool { return private(a) || netip.MustParsePrefix("192.0.2.0/24").Contains(a) }
	port := secondPort
	at := func(address string) string { return net.JoinHostPort(address, fmt.Sprint(sitePort)) }
	for _, x := range []struct{ engine, link string }{
		{"xray", server.ShadowsocksLink("test")}, {"sing-box", server.Hysteria2Link("test")}, {"WireGuard", server.WireGuardLink("test")},
	} {
		// second is the address of the site, at a port that tells the case.
		second := func(address string) string {
			port++
			return net.JoinHostPort(address, fmt.Sprint(port))
		}
		try := func(what string, answers []bool, to ...string) {
			t.Helper()
			if got := a.fromOnePort(to...); !slices.Equal(got, answers) {
				t.Errorf("%s, port %d: %s: answered %v, not %v", x.engine, port, what, got, answers)
			}
		}
		all := []bool{true, true, true, true}
		a.set(`{"direct":["`+near+`"]}`, x.link)
		it := second(site)
		try("the local network and the site", all, at(printer), it, at(printer), it)
		it = second(site)
		try("a site let past and the site", all, at(near), it, at(near), it)
		it = second(site)
		try("the site and the local network", all, it, at(printer), at(near), it)
		try("the local network and the site, over IPv6", []bool{true, false}, at(printer6), second(site6))
		if x.engine != "WireGuard" { // a name goes to a resolver this world has not
			if ips, err := a.lookup("172.19.0.2", "ip4", siteName); err != nil {
				t.Errorf("%s: %v", x.engine, err)
			} else {
				it = second(ips[0].String())
				try("the local network and the site by name", all, at(printer), it, at(printer), it)
			}
		}

		a.set(`{"closeLan":true}`, x.link)
		try("the closed network and the site", []bool{false, true}, at(printer), second(site))

		a.set(`{"share":{"on":true,"port":2080,"open":true},"direct":["`+near+`"]}`, x.link)
		out, err := exec.Command("ip", "netns", "exec", worldNS, "python3", "-c", deviceOnePort, theLAN, "192.0.2.10", "2080", at(near), second(site), at(near)).CombinedOutput()
		if err != nil || strings.Count(string(out), "True") != 3 {
			t.Errorf("%s, port %d: another device, a site let past and the site: %s %v", x.engine, port, out, err)
		}
	}
	a.vair.Disconnect()
	if got := a.fromOnePort(at(printer), net.JoinHostPort(site, fmt.Sprint(secondPort))); slices.Contains(got, true) {
		t.Errorf("without an engine: %v", got)
	}
	a.theLog()
}

// searches makes the search ask the servers of this world, and returns what makes
// one and compares what it says.
func searches(t *testing.T, a *apps) func(when string, blocked bool, want string) {
	at := func(address string, port int) string { return net.JoinHostPort(address, fmt.Sprint(port)) }
	leaks.Page4, leaks.Page6 = "http://"+at(near, seenPort)+"/", "http://"+at(site6, seenPort)+"/"
	leaks.STUN = []string{at(near, stunPort)}
	leaks.Resolver = netprobe.PlainResolver("172.19.0.2:53")
	a.must("a router", sh("ip netns exec "+worldNS+" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1"))
	return func(when string, blocked bool, want string) {
		t.Helper()
		if err := a.vair.CheckLeaks(blocked); err != nil {
			t.Errorf("%s: %v", when, err)
			return
		}
		var c struct {
			Leaks struct{ Found []leaks.Finding }
		}
		if err := json.Unmarshal([]byte(a.vair.Connection()), &c); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range c.Leaks.Found {
			got = append(got, f.What+" "+f.Verdict)
			own := f.Address == "192.0.2.10" || f.Address == "2001:db8:1::10"
			if around := f.Verdict == leaks.Leak || f.Verdict == leaks.Meant; f.What != leaks.Names && own != around {
				t.Errorf("%s: %+v", when, f)
			}
		}
		if all := strings.Join(got, ", "); all != want {
			t.Errorf("%s: %s, not %s", when, all, want)
		}
	}
}

// allEngines are the servers of this world, by what carries them.
func allEngines() []struct{ engine, link string } {
	return []struct{ engine, link string }{
		{"xray", server.ShadowsocksLink("test")}, {"sing-box", server.Hysteria2Link("test")}, {"WireGuard", server.WireGuardLink("test")},
	}
}

// searchedForLeaks: a tunnel that holds. Nothing of the search is on the wire but
// the packets that are meant to be.
func searchedForLeaks(t *testing.T, a *apps) {
	finds := searches(t, a)
	for _, x := range allEngines() {
		a.set(`{}`, x.link)
		finds(x.engine, false, "sites held, calls held, ipv6 shut, names held, around open")
		finds(x.engine+", Android's own block", true, "sites held, calls held, ipv6 shut, names held, around held")
		if x.engine != "WireGuard" { // whose server has no IPv6 here
			a.set(`{"ipv6":"tunnel"}`, x.link)
			finds(x.engine+", IPv6", false, "sites held, calls held, ipv6 held, names held, around open")
		}
	}
	a.vair.Disconnect()
	if err := a.vair.CheckLeaks(false); err == nil {
		t.Error("searched without a connection")
	}
	a.theLog()
}

// leaksFound: a tunnel with holes, and one that lets by what the user has let by.
func leaksFound(t *testing.T, a *apps) {
	finds := searches(t, a)
	holes := []string{near + "/32 via 192.0.2.1", site6 + "/128 via 2001:db8:1::1"}
	for _, x := range allEngines() {
		a.set(`{}`, x.link)
		for _, hole := range holes {
			a.must("a hole", sh("ip route add "+hole+" dev vt0 metric 0"))
		}
		tunnels := leaks.Resolver
		leaks.Resolver = netprobe.PlainResolver("192.0.2.1:53")
		finds(x.engine+", with holes", false, "sites leak, calls leak, ipv6 leak, names leak, around open")
		leaks.Resolver = tunnels
		for _, hole := range holes {
			a.must("no hole", sh("ip route del "+hole+" dev vt0"))
		}
		a.set(`{"mode":"only_selected","proxy":["`+site+`"]}`, x.link)
		finds(x.engine+", let by", false, "sites meant, calls meant, ipv6 shut, names held, around open")
	}
	a.vair.Disconnect()
	a.theLog()
}

// oneAfterAnother: each connection comes up at once, however many were before it
// and whatever the apps were in the middle of.
func oneAfterAnother(t *testing.T, a *apps) {
	for i := range 100 {
		for _, x := range allEngines() {
			a.set(`{}`, x.link)
			go a.fromOnePort(net.JoinHostPort(site, "9001"), net.JoinHostPort(site, "9002"))
			if i%10 == 0 {
				a.must(fmt.Sprint(x.engine, ", ", i, ": TCP"), a.get(site, sitePort))
				a.must(fmt.Sprint(x.engine, ", ", i, ": UDP"), a.packet(site, sitePort))
			}
		}
	}
	a.vair.Disconnect()
	a.theLog()
}

func searchedWithIPv6LetPast(t *testing.T, a *apps) {
	finds := searches(t, a)
	for _, x := range allEngines() {
		a.set(`{"ipv6":"direct"}`, x.link)
		finds(x.engine, false, "sites held, calls held, ipv6 meant, names held, around open")
	}
	a.vair.Disconnect()
	a.theLog()
}
