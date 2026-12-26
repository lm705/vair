// Package testworld is what the tests put around the library: an app, a VPN
// server, and sites.
package testworld

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

// Phone is an app for the tests: one network, and it counts the sockets it is
// asked to let past the tunnel.
type Phone struct {
	Refuse    atomic.Bool
	Protected atomic.Int64
	Mu        sync.Mutex // of what follows
	Lines     []string
	Tuns      []string
	States    []string // "state [server] detail"
	Changes   int
	Locals    string   // JSON
	Owners    []string // asked for
}

func (p *Phone) Protect(int32) bool {
	p.Protected.Add(1)
	return !p.Refuse.Load()
}
func (p *Phone) OpenTun(spec string) (int32, error) {
	p.Tuns = append(p.Tuns, spec)
	return 0, errors.New("no tunnel in a test")
}
func (p *Phone) Networks() (string, error) {
	return `[{"name":"wlan0","index":7,"mtu":1500,"type":"wifi","addresses":["192.0.2.10/24"],"dns":["192.0.2.1"],"gateways":["192.0.2.1"]},
	         {"name":"rmnet0","index":9,"mtu":1400,"type":"cellular","metered":true,"addresses":["198.51.100.7/30"],"dns":["198.51.100.5"]}]`, nil
}
func (p *Phone) LocalAddresses() (string, error) {
	p.Mu.Lock()
	defer p.Mu.Unlock()
	return cmp.Or(p.Locals, "[]"), nil
}
func (p *Phone) Owner(network, from, to string) int32 {
	p.Mu.Lock()
	defer p.Mu.Unlock()
	p.Owners = append(p.Owners, network+" "+from+" "+to)
	return 10123
}
func (p *Phone) State(state, server string, ms int64, detail string) {
	p.Mu.Lock()
	p.States = append(p.States, strings.TrimSpace(fmt.Sprintf("%s [%s] %s", state, server, detail)))
	p.Mu.Unlock()
}
func (p *Phone) Changed() {
	p.Mu.Lock()
	p.Changes++
	p.Mu.Unlock()
}
func (p *Phone) Log(level, line string) {
	p.Mu.Lock()
	p.Lines = append(p.Lines, level+" "+line)
	p.Mu.Unlock()
}

// Server is a VPN server at an address, with one name it knows. The phone speaks
// Shadowsocks with xray, and Hysteria2 and WireGuard with sing-box. A port of 0
// is not served.
//
// It is a sing-box and not an xray: all the xrays of a process share what protects
// their sockets, so a server on xray would count, and refuse, its own along with
// the phone's.
type Server struct {
	Addr                              string
	Shadowsocks, Hysteria2, WireGuard int
	VLESS                             int // without encryption
	Name, IP                          string
	Here                              string // addresses that are this machine to it
}

func (s Server) Run(t *testing.T) {
	in := fmt.Sprintf(`{"type":"shadowsocks","listen":"%s","listen_port":%d,"method":"aes-256-gcm","password":"secret"}`, s.Addr, s.Shadowsocks)
	if s.Hysteria2 != 0 {
		cert, key := selfSigned(t)
		in += fmt.Sprintf(`,{"type":"hysteria2","listen":"%s","listen_port":%d,"users":[{"password":"secret"}],
	      "tls":{"enabled":true,"certificate":[%q],"key":[%q]}}`, s.Addr, s.Hysteria2, cert, key)
	}
	if s.VLESS != 0 {
		in += fmt.Sprintf(`,{"type":"vless","listen":"%s","listen_port":%d,"users":[{"uuid":"%s"}]}`, s.Addr, s.VLESS, vlessUser)
	}
	wg := ""
	if s.WireGuard != 0 {
		mine, _ := wireGuardKey(1)
		_, phones := wireGuardKey(2)
		wg = fmt.Sprintf(`{"type":"wireguard","tag":"wg","address":["10.9.0.1/32"],"private_key":"%s","listen_port":%d,
	      "peers":[{"public_key":"%s","allowed_ips":["10.9.0.2/32"]}]}`, mine, s.WireGuard, phones)
	}
	here := ""
	if s.Here != "" {
		here = fmt.Sprintf(`"rules":[{"ip_cidr":["%s"],"outbound":"direct","override_address":"127.0.0.1"}],`, s.Here)
	}
	cfg := fmt.Sprintf(`{"log":{"disabled":true},
	  "dns":{"servers":[{"type":"hosts","tag":"names","predefined":{"%s":"%s"}}]},
	  "inbounds":[%s],"endpoints":[%s],"outbounds":[{"type":"direct","tag":"direct"}],
	  "route":{%s"final":"direct","default_domain_resolver":"names"}}`, s.Name, s.IP, in, wg, here)
	ctx := include.Context(context.Background())
	o, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	b, err := box.New(box.Options{Context: ctx, Options: o})
	if err == nil {
		err = b.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
}

// The links of the server.

func (s Server) ShadowsocksLink(name string) string {
	return fmt.Sprintf("ss://YWVzLTI1Ni1nY206c2VjcmV0@%s:%d#%s", s.Addr, s.Shadowsocks, name)
}

const vlessUser = "11111111-2222-4333-8444-555555555555"

// VLESSLink is of the server behind another port of its address.
func (s Server) VLESSLink(port int, name string) string {
	return fmt.Sprintf("vless://%s@%s:%d?type=tcp&security=none&encryption=none#%s", vlessUser, s.Addr, port, name)
}

func (s Server) Hysteria2Link(name string) string {
	return fmt.Sprintf("hysteria2://secret@%s:%d?sni=example.com&insecure=1#%s", s.Addr, s.Hysteria2, name)
}

func (s Server) WireGuardLink(name string) string {
	mine, _ := wireGuardKey(2)
	_, servers := wireGuardKey(1)
	return fmt.Sprintf("wireguard://%s@%s:%d?publickey=%s&address=10.9.0.2%%2F32#%s",
		url.QueryEscape(mine), s.Addr, s.WireGuard, url.QueryEscape(servers), name)
}

// wireGuardKey is a pair of a test's, the same in every process.
func wireGuardKey(n byte) (private, public string) {
	k, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{n}, 32))
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func selfSigned(t *testing.T) (cert, key string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"}, NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
}

// FreePort is a port nobody uses, over TCP and UDP.
func FreePort(t *testing.T) int {
	for {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		u, err := net.ListenPacket("udp", l.Addr().String())
		_ = l.Close()
		if err == nil {
			_ = u.Close()
			return l.Addr().(*net.TCPAddr).Port
		}
	}
}

// Echo sends back what it gets, over TCP and UDP.
func Echo(t *testing.T) (port int) {
	port = FreePort(t)
	EchoAt(t, "127.0.0.1", port)
	return port
}

// PageAt serves one empty page with a status.
func PageAt(t *testing.T, addr string, port, status int) int {
	return PageThat(t, addr, port, func() int { return status })
}

// PageThat is PageAt with the status asked for each time.
func PageThat(t *testing.T, addr string, port int, status func() int) int {
	l, err := net.Listen("tcp", net.JoinHostPort(addr, fmt.Sprint(port)))
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status()) })}
	t.Cleanup(func() { _ = s.Close() })
	go func() { _ = s.Serve(l) }()
	return port
}

func EchoAt(t *testing.T, addr string, port int) {
	at := net.JoinHostPort(addr, fmt.Sprint(port))
	l, err := net.Listen("tcp", at)
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.ListenPacket("udp", at)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = l.Close(), u.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, a, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = u.WriteTo(b[:n], a)
		}
	}()
}
