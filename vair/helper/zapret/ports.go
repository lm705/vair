package zapret

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The capture ports. What the engine intercepts is the service's to set (see
// command.go), but which ports a strategy needs is something only its profiles
// say: a QUIC profile filters on udp/443, a voice profile on udp/50000-50100.
// So the capture is the service's defaults plus every port the profiles
// themselves filter on — read from their --filter-tcp/--filter-udp, never from
// a capture option the preset sets for itself (those are dropped). A profile
// cannot widen the capture past what it then filters on, and the exclusion that
// keeps the tunnel out is ANDed in after this either way.

// PortRange is one port (Lo == Hi) or an inclusive range.
type PortRange struct{ Lo, Hi int }

func (r PortRange) String() string {
	if r.Lo == r.Hi {
		return strconv.Itoa(r.Lo)
	}
	return strconv.Itoa(r.Lo) + "-" + strconv.Itoa(r.Hi)
}

// ParsePorts reads the value of a --filter-tcp/--filter-udp option: a comma
// list of ports and lo-hi ranges. An entry that is not a plain port or range —
// "*", a "~" negation, a typo — is skipped: it cannot be turned into a capture
// list, and a profile that filters on "everything but" gets no extra capture.
func ParsePorts(v string) []PortRange {
	var out []PortRange
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			continue
		}
		out = append(out, PortRange{a, b})
	}
	return out
}

// FilterPorts collects the ports the profiles in args filter on.
func FilterPorts(args []string) (tcp, udp []PortRange) {
	for _, a := range args {
		name, value, ok := strings.Cut(a, "=")
		if !ok {
			continue
		}
		switch name {
		case "--filter-tcp":
			tcp = append(tcp, ParsePorts(value)...)
		case "--filter-udp":
			udp = append(udp, ParsePorts(value)...)
		}
	}
	return tcp, udp
}

// Ports turns plain port numbers into single-port ranges, dropping any that are
// out of range.
func Ports(ps ...int) []PortRange {
	out := make([]PortRange, 0, len(ps))
	for _, p := range ps {
		if p > 0 && p <= 65535 {
			out = append(out, PortRange{p, p})
		}
	}
	return out
}

// MergePorts returns the union of the sets: sorted, with overlapping and
// adjacent ranges joined, so the same capture is written the same way whatever
// order the profiles came in.
func MergePorts(sets ...[]PortRange) []PortRange {
	var all []PortRange
	for _, s := range sets {
		all = append(all, s...)
	}
	if len(all) == 0 {
		return nil
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Lo != all[j].Lo {
			return all[i].Lo < all[j].Lo
		}
		return all[i].Hi < all[j].Hi
	})
	out := []PortRange{all[0]}
	for _, r := range all[1:] {
		last := &out[len(out)-1]
		if r.Lo <= last.Hi+1 {
			if r.Hi > last.Hi {
				last.Hi = r.Hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// PortList renders ranges as the comma list both engines' capture takes:
// "80,443,50000-50100".
func PortList(rs []PortRange) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.String()
	}
	return strings.Join(parts, ",")
}

// rawPortRange and rawPortOne find the destination ports a WinDivert
// expression names: "udp.DstPort>=50000 and udp.DstPort<=50099" and
// "udp.DstPort==19302" (a single = is WinDivert's too).
var (
	rawPortRange = regexp.MustCompile(`\b(tcp|udp)\.DstPort\s*>=\s*(\d+)\s+and\s+(tcp|udp)\.DstPort\s*<=\s*(\d+)`)
	rawPortOne   = regexp.MustCompile(`\b(tcp|udp)\.DstPort\s*==?\s*(\d+)`)
)

// RawPartPorts reads the destination ports out of a --wf-raw-part expression:
// what a capture by content can catch, as ports, for whoever has to let the
// engine's packets out (the kill-switch's blocks). An expression with a
// negation in it yields nothing — "not udp.DstPort==53" names a port it does
// not catch — and so does one that names no port at all, such as a match on
// the STUN magic cookie alone.
func RawPartPorts(expr string) (tcp, udp []PortRange) {
	low := strings.ToLower(expr)
	if strings.Contains(low, "not ") || strings.Contains(low, "not(") || strings.Contains(expr, "!") {
		return nil, nil
	}
	add := func(proto string, lo, hi int) {
		if lo < 1 || hi > 65535 || lo > hi {
			return
		}
		if proto == "tcp" {
			tcp = append(tcp, PortRange{lo, hi})
		} else {
			udp = append(udp, PortRange{lo, hi})
		}
	}
	for _, m := range rawPortRange.FindAllStringSubmatch(expr, -1) {
		if m[1] != m[3] {
			continue
		}
		lo, _ := strconv.Atoi(m[2])
		hi, _ := strconv.Atoi(m[4])
		add(m[1], lo, hi)
	}
	for _, m := range rawPortOne.FindAllStringSubmatch(expr, -1) {
		n, _ := strconv.Atoi(m[2])
		add(m[1], n, n)
	}
	return tcp, udp
}
