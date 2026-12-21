package zapret

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"vair/helper/api"
)

// The bypass for the VPN servers' own handshake (3.0.0; UDP servers 3.1.0).
//
// The site presets act on the sites a user picked; this acts on the handshake
// the VPN engine sends to its server — the one a DPI that blocks VPN servers
// reads. Its profiles go in front of the presets' profiles: the engine takes
// the first profile that matches, so the server's connection is never handed to
// a site recipe, even when the server sits in an address range a site set
// covers (a CDN). The profiles match only the servers they are given, on their
// ports, and act only on the handshake:
//
//   - a TLS server (VLESS, Trojan, VMess with TLS or REALITY, an HTTPS proxy,
//     AnyTLS) by its address, and by the server name its ClientHello carries
//     where the configuration says it, once the engine has seen the ClientHello
//     (--filter-l7=tls);
//   - a QUIC server (Hysteria, Hysteria2, TUIC) and a WireGuard server by
//     address and port alone, from the first packet: there is no name to match
//     (WireGuard has none, and a CDN does not carry arbitrary UDP), and the
//     service captures only the handshake of these servers in the first place
//     (CaptureFilter on Windows, the nft rules on Linux) — the tunnel's own
//     packets never reach the engine.
//
// A VPN strategy is authored strategy-only, one profile: what it applies to is
// the service's to say, so a filter, a list or a second profile in its file is
// refused rather than dropped. A file that tried to widen itself is a broken
// bundle. Each strategy is for one kind of server (Preset.Kind), and acts only
// on that kind's handshake: the service puts the payload filter in front of it
// (vpnPayloads), and a --payload of its own may only narrow it — desync on the
// tunnel's data breaks the tunnel.

// vpnOptions are the options a VPN strategy may carry: the desync itself and
// the in-profile filters that narrow it.
var vpnOptions = set("--payload", "--lua-desync", "--blob", "--out-range", "--in-range", "--comment")

// vpnPayloads are the payloads each kind's profile passes to its strategy: the
// kind's handshake. WireGuard's includes "unknown" for Cloudflare WARP, whose
// initiation carries its client id in the three reserved bytes; zapret2 takes
// an initiation only with those bytes zero (protocol.c,
// IsWireguardHandshakeInitiation), so WARP's arrives unknown. Nothing else of a
// WireGuard server's reaches the engine — the capture takes only packets of the
// initiation's shape for it — so the unknown here is that initiation.
var vpnPayloads = map[string][]string{
	api.VPNProtoTLS:       {"tls_client_hello"},
	api.VPNProtoQUIC:      {"quic_initial"},
	api.VPNProtoWireGuard: {"wireguard_initiation", "unknown"},
}

// VPNKind is a server's or a strategy's kind as the service names it: the empty
// kind is TLS, the kind every server and strategy had before UDP ones existed.
func VPNKind(kind string) (string, error) {
	switch kind {
	case "", api.VPNProtoTLS:
		return api.VPNProtoTLS, nil
	case api.VPNProtoQUIC, api.VPNProtoWireGuard:
		return kind, nil
	}
	return "", fmt.Errorf("%q is not a kind of VPN server", clip(kind))
}

// UDPKind reports whether kind's servers speak UDP.
func UDPKind(kind string) bool { return kind == api.VPNProtoQUIC || kind == api.VPNProtoWireGuard }

// ParseVPNStrategy gates a VPN strategy file for servers of the given kind and
// returns its options, the --blob ones apart (they are globals of the engine
// and go in front).
func ParseVPNStrategy(data []byte, kind string) (args, blobs []string, err error) {
	kind, err = VPNKind(kind)
	if err != nil {
		return nil, nil, err
	}
	toks, err := ParsePreset(data)
	if err != nil {
		return nil, nil, err
	}
	desync := 0
	for _, t := range toks {
		name, value, _ := strings.Cut(t, "=")
		if !vpnOptions[name] {
			return nil, nil, fmt.Errorf("a VPN strategy may not use %s: what it applies to is the service's to say", name)
		}
		switch name {
		case "--blob":
			blobs = appendOnce(blobs, t)
			continue
		case "--lua-desync":
			desync++
		case "--payload":
			if err := checkVPNPayload(value, kind); err != nil {
				return nil, nil, err
			}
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

// checkVPNPayload refuses a --payload that names anything but the kind's
// handshake: "all", "known", an inversion or another protocol's payload would
// let the strategy act on the tunnel's own packets.
func checkVPNPayload(value, kind string) error {
	allowed := map[string]bool{}
	for _, p := range vpnPayloads[kind] {
		allowed[p] = true
	}
	if value == "" {
		return fmt.Errorf("a VPN strategy for %s servers has an empty --payload", kind)
	}
	for _, p := range strings.Split(value, ",") {
		if !allowed[p] {
			return fmt.Errorf("a VPN strategy for %s servers may act only on %s, not on %q", kind, strings.Join(vpnPayloads[kind], ", "), clip(p))
		}
	}
	return nil
}

// VPNTarget is one VPN server, checked: its kind, address, port, the server
// name its TLS handshake carries ("" when unknown or a UDP server) and the
// further ports a UDP server hops between.
type VPNTarget struct {
	Kind  string
	IP    netip.Addr
	Port  int
	SNI   string
	Ports []PortRange
}

// AllPorts are the ports the server answers on: its port and the hop ranges.
func (t VPNTarget) AllPorts() []PortRange {
	return MergePorts(append(Ports(t.Port), t.Ports...))
}

// key is what makes two servers the same one: the ports they answer on taken
// together, however the request spread them between Port and Ports.
func (t VPNTarget) key() string {
	return t.Kind + "|" + t.IP.String() + "|" + t.SNI + "|" + PortList(t.AllPorts())
}

// CleanVPNTargets checks the servers of a request and returns them
// de-duplicated in a fixed order. An address that will not parse, a port out of
// range, a server name that is not one or a kind that is not known is refused,
// not dropped: the list goes into files the engine reads, and a quietly
// shortened list would leave a server without the bypass and nobody told.
func CleanVPNTargets(in []api.DPIVPNTarget) ([]VPNTarget, error) {
	if len(in) > api.MaxVPNTargets {
		return nil, fmt.Errorf("%d VPN servers is over the %d limit", len(in), api.MaxVPNTargets)
	}
	seen := map[string]bool{}
	udpAddrs := map[netip.Addr]bool{}
	var out []VPNTarget
	for _, t := range in {
		kind, err := VPNKind(t.Proto)
		if err != nil {
			return nil, err
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(t.IP))
		if err != nil || ip.IsUnspecified() || ip.IsLoopback() || ip.Zone() != "" {
			return nil, fmt.Errorf("VPN server address %q is not acceptable", clip(t.IP))
		}
		ip = ip.Unmap()
		if t.Port < 1 || t.Port > 65535 {
			return nil, fmt.Errorf("VPN server port %d is out of range", t.Port)
		}
		v := VPNTarget{Kind: kind, IP: ip, Port: t.Port}
		if UDPKind(kind) {
			// Matched by address and ports alone: a name would only look like a
			// filter that is not there.
			if strings.TrimSpace(t.SNI) != "" {
				return nil, fmt.Errorf("a %s VPN server is matched by its address and ports; it carries no server name", kind)
			}
			if v.Ports, err = parseHopPorts(t.Ports); err != nil {
				return nil, err
			}
			udpAddrs[ip] = true
		} else {
			if strings.TrimSpace(t.Ports) != "" {
				return nil, errors.New("only a UDP VPN server has further ports")
			}
			if strings.TrimSpace(t.SNI) != "" {
				// A Reality mask name or a TLS server name — a host name either way.
				// An address written as the name says nothing a hostlist can match.
				if _, err := netip.ParseAddr(strings.TrimSpace(t.SNI)); err != nil {
					if v.SNI, err = CleanDomain(t.SNI); err != nil {
						return nil, fmt.Errorf("VPN server name %q: %w", clip(t.SNI), err)
					}
				}
			}
		}
		if k := v.key(); !seen[k] {
			seen[k] = true
			out = append(out, v)
		}
	}
	if len(udpAddrs) > api.MaxVPNUDPServers {
		return nil, fmt.Errorf("%d UDP VPN servers is over the %d limit", len(udpAddrs), api.MaxVPNUDPServers)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if c := a.IP.Compare(b.IP); c != 0 {
			return c < 0
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.SNI != b.SNI {
			return a.SNI < b.SNI
		}
		return PortList(a.Ports) < PortList(b.Ports)
	})
	return out, nil
}

// parseHopPorts reads a UDP server's further ports, "20000-30000,443", strictly:
// unlike a preset's filter, which ParsePorts reads leniently, an entry here
// that will not parse is refused — the ports go into the engine's filter, and a
// range quietly dropped would leave the server's hops without the bypass.
func parseHopPorts(v string) ([]PortRange, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, nil
	}
	parts := strings.Split(v, ",")
	if len(parts) > api.MaxVPNPortRanges {
		return nil, fmt.Errorf("a VPN server with %d port ranges is over the %d limit", len(parts), api.MaxVPNPortRanges)
	}
	var out []PortRange
	for _, part := range parts {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			hi = lo
		}
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b, err2 := strconv.Atoi(strings.TrimSpace(hi))
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("VPN server ports %q are not acceptable", clip(v))
		}
		out = append(out, PortRange{a, b})
	}
	return MergePorts(out), nil
}

// VPNFiles are the files the VPN profiles read, and what goes in them. The TLS
// servers split in two: those with a server name are matched by address AND
// name (a CDN address alone would also catch the sites behind it), those
// without by address alone. The UDP servers have a file per kind.
type VPNFiles struct {
	// NamedIPs and Names are the files of the TLS servers with a name; AnyIPs
	// the file of those without one; QUICIPs and WireGuardIPs those of the UDP
	// servers. Paths, which the caller decides.
	NamedIPs, Names, AnyIPs, QUICIPs, WireGuardIPs string
}

// VPNContents is what each file holds, one entry per line, and the ports of
// each kind of server.
type VPNContents struct {
	NamedIPs, Names, AnyIPs, QUICIPs, WireGuardIPs  []string
	NamedPorts, AnyPorts, QUICPorts, WireGuardPorts []PortRange
}

// SplitVPNTargets sorts the servers into their kinds.
func SplitVPNTargets(ts []VPNTarget) VPNContents {
	var c VPNContents
	var np, ap, qp, wp []PortRange
	for _, t := range ts {
		switch {
		case t.Kind == api.VPNProtoQUIC:
			c.QUICIPs = appendOnce(c.QUICIPs, t.IP.String())
			qp = append(qp, t.AllPorts()...)
		case t.Kind == api.VPNProtoWireGuard:
			c.WireGuardIPs = appendOnce(c.WireGuardIPs, t.IP.String())
			wp = append(wp, t.AllPorts()...)
		case t.SNI != "":
			c.NamedIPs = appendOnce(c.NamedIPs, t.IP.String())
			c.Names = appendOnce(c.Names, t.SNI)
			np = append(np, Ports(t.Port)...)
		default:
			c.AnyIPs = appendOnce(c.AnyIPs, t.IP.String())
			ap = append(ap, Ports(t.Port)...)
		}
	}
	c.NamedPorts, c.AnyPorts = MergePorts(np), MergePorts(ap)
	c.QUICPorts, c.WireGuardPorts = MergePorts(qp), MergePorts(wp)
	return c
}

// Kinds are the kinds of server the contents have.
func (c VPNContents) Kinds() []string {
	var out []string
	if len(c.NamedIPs) > 0 || len(c.AnyIPs) > 0 {
		out = append(out, api.VPNProtoTLS)
	}
	if len(c.QUICIPs) > 0 {
		out = append(out, api.VPNProtoQUIC)
	}
	if len(c.WireGuardIPs) > 0 {
		out = append(out, api.VPNProtoWireGuard)
	}
	return out
}

// UDPAddrs are the addresses of the UDP servers, whose capture the service
// narrows to their handshake.
func (c VPNContents) UDPAddrs() []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, s := range append(append([]string{}, c.QUICIPs...), c.WireGuardIPs...) {
		if a, err := netip.ParseAddr(s); err == nil && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// UDPPorts are the ports of the UDP servers.
func (c VPNContents) UDPPorts() []PortRange {
	return MergePorts(append(append([]PortRange{}, c.QUICPorts...), c.WireGuardPorts...))
}

// VPNStrategies are the gated strategies (ParseVPNStrategy) for each kind of
// server, nil for a kind with none.
type VPNStrategies struct {
	TLS, QUIC, WireGuard []string
}

// VPNGroups builds the profiles of the VPN bypass from the strategies and the
// servers: for the TLS servers one with a name and one without, then one per
// UDP kind — each only when it has both a strategy and servers. An empty list
// file means no filter at all to the engine — the profile would take every
// handshake on those ports — so a kind with no servers gets no profile rather
// than an empty file.
func VPNGroups(s VPNStrategies, c VPNContents, f VPNFiles) []Group {
	var out []Group
	// Each ends on --new, as every line of a site preset does: the engine with
	// the VPN servers' bypass alone has no preset after it to bring one, and a
	// command line without any is refused (hasProfile). The payload filter goes
	// before the strategy, which may narrow it and nothing more.
	profile := func(head []string, kind string, strategy []string) []string {
		args := append(append([]string{}, head...), "--payload="+strings.Join(vpnPayloads[kind], ","))
		return append(append(args, strategy...), "--new")
	}
	tls := func(ports []PortRange) []string {
		return []string{"--filter-tcp=" + PortList(ports), "--filter-l7=tls"}
	}
	if s.TLS != nil {
		if len(c.NamedIPs) > 0 && len(c.Names) > 0 {
			out = append(out, Group{Args: profile(tls(c.NamedPorts), api.VPNProtoTLS, s.TLS), Ipsets: []string{f.NamedIPs}, Hostlists: []string{f.Names}})
		}
		if len(c.AnyIPs) > 0 {
			out = append(out, Group{Args: profile(tls(c.AnyPorts), api.VPNProtoTLS, s.TLS), Ipsets: []string{f.AnyIPs}})
		}
	}
	// The UDP servers' packets reach the engine by their handshake's shape
	// (ByHandshake), not by these ports: a capture by port would take the
	// tunnel's every packet, and another program's traffic on the same ports.
	udp := func(ports []PortRange) []string { return []string{"--filter-udp=" + PortList(ports)} }
	if s.QUIC != nil && len(c.QUICIPs) > 0 {
		out = append(out, Group{Args: profile(udp(c.QUICPorts), api.VPNProtoQUIC, s.QUIC), Ipsets: []string{f.QUICIPs}, ByHandshake: true})
	}
	if s.WireGuard != nil && len(c.WireGuardIPs) > 0 {
		out = append(out, Group{Args: profile(udp(c.WireGuardPorts), api.VPNProtoWireGuard, s.WireGuard), Ipsets: []string{f.WireGuardIPs}, ByHandshake: true})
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
