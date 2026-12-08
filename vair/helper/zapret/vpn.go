package zapret

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"vair/helper/api"
)

// The bypass for the VPN servers' own handshake (3.0.0).
//
// The site presets act on the sites a user picked; this acts on the TLS
// handshake the VPN engine sends to its server — the one a DPI that blocks VPN
// servers reads. It is one profile, put in front of the presets' profiles: the
// engine takes the first profile that matches, so the server's connection is
// never handed to a site recipe, even when the server sits in an address range
// a site set covers (a CDN). The profile matches only the servers it is given —
// by address, and by the server name the handshake carries where the
// configuration says it — on their ports, and only a TLS ClientHello.
//
// A VPN strategy is authored strategy-only, one profile: what it applies to is
// the service's to say, so a filter, a list or a second profile in its file is
// refused rather than dropped. A file that tried to widen itself is a broken
// bundle.

// vpnOptions are the options a VPN strategy may carry: the desync itself and
// the in-profile filters that narrow it.
var vpnOptions = set("--payload", "--lua-desync", "--blob", "--out-range", "--in-range", "--comment")

// ParseVPNStrategy gates a VPN strategy file and returns its options, the
// --blob ones apart (they are globals of the engine and go in front).
func ParseVPNStrategy(data []byte) (args, blobs []string, err error) {
	toks, err := ParsePreset(data)
	if err != nil {
		return nil, nil, err
	}
	desync := 0
	for _, t := range toks {
		name, _, _ := strings.Cut(t, "=")
		if !vpnOptions[name] {
			return nil, nil, fmt.Errorf("a VPN strategy may not use %s: what it applies to is the service's to say", name)
		}
		switch name {
		case "--blob":
			blobs = appendOnce(blobs, t)
			continue
		case "--lua-desync":
			desync++
		}
		args = append(args, t)
	}
	if desync == 0 {
		return nil, nil, errors.New("a VPN strategy has no --lua-desync")
	}
	if err := CheckBlobRefs(data); err != nil {
		return nil, nil, err
	}
	return args, blobs, nil
}

// VPNTarget is one VPN server, checked: its address, TCP port and the server
// name its handshake carries ("" when unknown).
type VPNTarget struct {
	IP   netip.Addr
	Port int
	SNI  string
}

// CleanVPNTargets checks the servers of a request and returns them
// de-duplicated in a fixed order. An address that will not parse, a port out of
// range or a server name that is not one is refused, not dropped: the list goes
// into files the engine reads, and a quietly shortened list would leave a server
// without the bypass and nobody told.
func CleanVPNTargets(in []api.DPIVPNTarget) ([]VPNTarget, error) {
	if len(in) > api.MaxVPNTargets {
		return nil, fmt.Errorf("%d VPN servers is over the %d limit", len(in), api.MaxVPNTargets)
	}
	seen := map[VPNTarget]bool{}
	var out []VPNTarget
	for _, t := range in {
		ip, err := netip.ParseAddr(strings.TrimSpace(t.IP))
		if err != nil || ip.IsUnspecified() || ip.IsLoopback() || ip.Zone() != "" {
			return nil, fmt.Errorf("VPN server address %q is not acceptable", clip(t.IP))
		}
		ip = ip.Unmap()
		if t.Port < 1 || t.Port > 65535 {
			return nil, fmt.Errorf("VPN server port %d is out of range", t.Port)
		}
		sni := ""
		if strings.TrimSpace(t.SNI) != "" {
			// A Reality mask name or a TLS server name — a host name either way.
			// An address written as the name says nothing a hostlist can match.
			if _, err := netip.ParseAddr(strings.TrimSpace(t.SNI)); err != nil {
				if sni, err = CleanDomain(t.SNI); err != nil {
					return nil, fmt.Errorf("VPN server name %q: %w", clip(t.SNI), err)
				}
			}
		}
		v := VPNTarget{IP: ip, Port: t.Port, SNI: sni}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].IP.Compare(out[j].IP); c != 0 {
			return c < 0
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].SNI < out[j].SNI
	})
	return out, nil
}

// VPNFiles are the files the VPN profile reads, and what goes in them. The
// targets split in two: those with a server name are matched by address AND
// name (a CDN address alone would also catch the sites behind it), those
// without by address alone.
type VPNFiles struct {
	// NamedIPs and Names are the files of the servers with a name; AnyIPs the
	// file of the servers without one. Paths, which the caller decides.
	NamedIPs, Names, AnyIPs string
}

// VPNContents is what each file holds, one entry per line, and the ports of
// each kind of server.
type VPNContents struct {
	NamedIPs, Names, AnyIPs []string
	NamedPorts, AnyPorts    []PortRange
}

// SplitVPNTargets sorts the servers into the two kinds.
func SplitVPNTargets(ts []VPNTarget) VPNContents {
	var c VPNContents
	var np, ap []int
	for _, t := range ts {
		if t.SNI != "" {
			c.NamedIPs = appendOnce(c.NamedIPs, t.IP.String())
			c.Names = appendOnce(c.Names, t.SNI)
			np = append(np, t.Port)
		} else {
			c.AnyIPs = appendOnce(c.AnyIPs, t.IP.String())
			ap = append(ap, t.Port)
		}
	}
	c.NamedPorts = MergePorts(Ports(np...))
	c.AnyPorts = MergePorts(Ports(ap...))
	return c
}

// VPNGroups builds the profiles of the VPN bypass from a gated strategy and the
// servers: one for the servers with a name, one for those without, each only
// when it has servers. An empty list file means no filter at all to the engine
// — the profile would take every handshake on those ports — so a kind with no
// servers gets no profile rather than an empty file.
func VPNGroups(strategy []string, c VPNContents, f VPNFiles) []Group {
	var out []Group
	head := func(ports []PortRange) []string {
		return []string{"--filter-tcp=" + PortList(ports), "--filter-l7=tls"}
	}
	// Each ends on --new, as every line of a site preset does: the engine with
	// the VPN servers' bypass alone has no preset after it to bring one, and a
	// command line without any is refused (hasProfile).
	profile := func(ports []PortRange) []string {
		return append(append(head(ports), strategy...), "--new")
	}
	if len(c.NamedIPs) > 0 && len(c.Names) > 0 {
		out = append(out, Group{Args: profile(c.NamedPorts), Ipsets: []string{f.NamedIPs}, Hostlists: []string{f.Names}})
	}
	if len(c.AnyIPs) > 0 {
		out = append(out, Group{Args: profile(c.AnyPorts), Ipsets: []string{f.AnyIPs}})
	}
	return out
}

// PortsCovered reports whether every port of want is inside have — whether the
// servers of a new list can be served by an engine started with have's ports.
func PortsCovered(want, have []PortRange) bool {
	for _, w := range want {
		ok := false
		for _, h := range have {
			if w.Lo >= h.Lo && w.Hi <= h.Hi {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// ListBody is a list file's content: one entry per line.
func ListBody(entries []string) []byte {
	if len(entries) == 0 {
		return nil
	}
	return []byte(strings.Join(entries, "\n") + "\n")
}
