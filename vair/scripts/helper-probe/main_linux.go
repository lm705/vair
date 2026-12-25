//go:build linux

// Command helper-probe drives the Linux helper service's DPI engine and TUN the
// way the app does, one step per argument, and prints every answer. A
// development tool: it is how nfqws2 and the kill-switch under the service are
// checked in a test VM without the GUI.
//
//	sudo helper-probe hello bundle=/path/to/embed dpi=auto,svc=discord status wait=20 dpistop
//	sudo helper-probe hello start=tun.json,ks,srv=203.0.113.10 wait=30 stop
//
// Steps: hello[=<protocol>],
// start=<sing-box config>[,ks][,lan][,noipv6][,noipv6dns][,srv=<ip>]…
// (start_tun; noipv6 is "IPv6: Blocked", noipv6dns holds DNS over IPv6 alone,
// srv are the server addresses the blocks let through), stop,
// status (dpi_status), manifest, bundle=<dir with
// zapret.json, zapret.json.sig, bundle.tar.gz>, dpi=<preset>[,svc=<id>]…
// [,net=<id>]…[,dom=<host>]…[,game][,vpn=<strategy>,t=<ip>:<port>[:<sni>]…]
// [,quic=<strategy>,q=<IPv4>:<port>[:<hop range>]…][,wg=<strategy>,w=<IPv4>:<port>…],
// dpistop, lookup=<DNS server>,<name>[,plain], wait=<seconds>. A dpi= with no svc, net or dom runs the VPN
// servers' bypass alone. The connection is the
// engine's owner: it stops when the probe exits.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vair/helper/api"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Println("ERROR:", err)
		os.Exit(1)
	}
}

func run(steps []string) error {
	nc, err := net.DialTimeout("unix", api.SocketPath, 5*time.Second)
	if err != nil {
		return fmt.Errorf("dial %s: %w", api.SocketPath, err)
	}
	defer nc.Close()
	c := api.NewConn(nc)
	frames := make(chan *api.Response, 256)
	go func() {
		for {
			r, err := c.ReadResponse()
			if err != nil {
				close(frames)
				return
			}
			frames <- r
		}
	}()
	id := uint64(0)
	call := func(req *api.Request) (*api.Response, error) {
		id++
		req.ID = id
		if err := c.WriteRequest(req); err != nil {
			return nil, err
		}
		for {
			select {
			case r, ok := <-frames:
				if !ok {
					return nil, errors.New("the service closed the connection")
				}
				if r.ID == 0 {
					printFrame(r)
					continue
				}
				return r, nil
			case <-time.After(60 * time.Second):
				return nil, errors.New("no answer")
			}
		}
	}

	for _, step := range steps {
		name, arg, _ := strings.Cut(step, "=")
		var req *api.Request
		switch name {
		case "hello":
			// hello=<n> speaks an older app's protocol (2.7.x: 5).
			p := api.ProtocolVersion
			if n, err := strconv.Atoi(arg); err == nil && n > 0 {
				p = n
			}
			req = &api.Request{Op: api.OpHello, Protocol: p}
		case "start":
			parts := strings.Split(arg, ",")
			cfg, err := os.ReadFile(parts[0])
			if err != nil {
				return err
			}
			req = &api.Request{Op: api.OpStartTUN, Config: cfg, LeaseSec: 60}
			for _, p := range parts[1:] {
				k, v, _ := strings.Cut(p, "=")
				switch k {
				case "ks":
					req.KillSwitch = true
				case "lan":
					req.AllowLAN = true
				case "noipv6":
					req.BlockIPv6 = true
				case "noipv6dns":
					req.HoldIPv6DNS = true
				case "srv":
					req.ServerIPs = append(req.ServerIPs, v)
				default:
					return fmt.Errorf("start: unknown part %q", p)
				}
			}
		case "stop":
			req = &api.Request{Op: api.OpStop}
		case "status":
			req = &api.Request{Op: api.OpDPIStatus}
		case "lookup":
			server, host, _ := strings.Cut(arg, ",")
			host, plain := strings.CutSuffix(host, ",plain")
			req = &api.Request{Op: api.OpLookup, ServerIPs: []string{server}, Name: host, PlainDNS: plain}
		case "manifest":
			req = &api.Request{Op: api.OpDPIManifest}
		case "bundle":
			read := func(f string) ([]byte, error) { return os.ReadFile(filepath.Join(arg, f)) }
			m, err := read("zapret.json")
			if err != nil {
				return err
			}
			sig, err := read("zapret.json.sig")
			if err != nil {
				return err
			}
			arc, err := read("bundle.tar.gz")
			if err != nil {
				return err
			}
			req = &api.Request{Op: api.OpPutDPIBundle, Manifest: m, Sig: strings.TrimSpace(string(sig)), Bundle: arc}
		case "dpi":
			parts := strings.Split(arg, ",")
			req = &api.Request{Op: api.OpDPIStart, Preset: parts[0]}
			for _, p := range parts[1:] {
				k, v, _ := strings.Cut(p, "=")
				switch k {
				case "svc":
					req.Services = append(req.Services, v)
				case "net":
					req.Subnets = append(req.Subnets, v)
				case "dom":
					req.Domains = append(req.Domains, v)
				case "game":
					req.GameFilter = true
				case "vpn":
					// The VPN servers' bypass: vpn=<strategy>, then t=<ip>:<port>[:<sni>]…
					if req.VPN == nil {
						req.VPN = &api.DPIVPN{}
					}
					req.VPN.Strategy = v
				case "t":
					f := strings.Split(v, ":")
					if len(f) < 2 || req.VPN == nil {
						return fmt.Errorf("dpi: t=<ip>:<port>[:<sni>] after vpn=<strategy>")
					}
					port, _ := strconv.Atoi(f[1])
					t := api.DPIVPNTarget{IP: f[0], Port: port}
					if len(f) > 2 {
						t.SNI = f[2]
					}
					req.VPN.Targets = append(req.VPN.Targets, t)
				case "quic", "wg":
					// The UDP servers' (3.1.0): quic=<strategy> / wg=<strategy>, then
					// q=<IPv4>:<port>[:<hop range>] / w=<IPv4>:<port>; one hop range,
					// as "," separates the parts.
					if req.VPN == nil {
						req.VPN = &api.DPIVPN{}
					}
					if k == "quic" {
						req.VPN.QUIC = v
					} else {
						req.VPN.WireGuard = v
					}
				case "q", "w":
					f := strings.SplitN(v, ":", 3)
					if len(f) < 2 || req.VPN == nil {
						return fmt.Errorf("dpi: %s=<ip>:<port> after quic= or wg=", k)
					}
					port, _ := strconv.Atoi(f[1])
					t := api.DPIVPNTarget{IP: f[0], Port: port, Proto: api.VPNProtoQUIC}
					if k == "w" {
						t.Proto = api.VPNProtoWireGuard
					}
					if len(f) > 2 {
						t.Ports = f[2]
					}
					req.VPN.Targets = append(req.VPN.Targets, t)
				default:
					return fmt.Errorf("dpi: unknown part %q", p)
				}
			}
		case "dpistop":
			req = &api.Request{Op: api.OpDPIStop}
		case "wait":
			n, _ := strconv.Atoi(arg)
			fmt.Printf("-- waiting %ds\n", n)
			deadline := time.After(time.Duration(n) * time.Second)
		loop:
			for {
				select {
				case r, ok := <-frames:
					if !ok {
						return errors.New("the service closed the connection")
					}
					printFrame(r)
				case <-deadline:
					break loop
				}
			}
			continue
		default:
			return fmt.Errorf("unknown step %q", step)
		}
		r, err := call(req)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		b, _ := json.Marshal(r)
		fmt.Printf("%s -> %s\n", name, clip(string(b), 1500))
	}
	return nil
}

func printFrame(r *api.Response) {
	if r.Log != nil {
		fmt.Printf("   [%s %s] %s\n", r.Log.Src, r.Log.Lvl, clip(r.Log.Text, 300))
		return
	}
	b, _ := json.Marshal(r)
	fmt.Printf("   frame %s\n", clip(string(b), 300))
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
