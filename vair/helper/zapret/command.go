package zapret

import (
	"fmt"
	"strconv"
	"strings"
)

// Assembling winws2's command line. The service owns the globals — the standard
// Lua, the capture ports, and the --wf-raw-filter exclusion that keeps the
// tunnel out of interception (see filter.go) — and the preset owns the
// strategy: the profiles after --new with their filters and --lua-desync. This
// split is deliberate. What winws2 intercepts, and what it must never touch, is
// a safety property the service must hold whatever preset is chosen; how it
// mangles what it does intercept is the preset's to say.
//
// So a preset is authored strategy-only, and this builder adds the globals in
// front of it. A preset that nonetheless carries a service-owned global is not
// trusted to override one: its --lua-init, --wf-tcp-out and --wf-udp-out are
// dropped (the service's win), and its inline --wf-raw-filter is merged with the
// exclusion by AND rather than replacing it — losing the exclusion would be the
// one error that corrupts the tunnel.

// StandardLua are the Lua files every run connects, bundle-relative. They are
// bundle files, so the manifest's SHA-256 covers them; the preset gate refuses
// any other Lua.
var StandardLua = []string{"lua/zapret-lib.lua", "lua/zapret-antidpi.lua", "lua/zapret-auto.lua"}

// VairLua is Vair's own Lua: functions that strategies carried over from other
// projects call by the names they have there (hostfakesplit_multi, for Zapret
// GUI's), written for Vair on zapret2's helpers. Loaded after StandardLua when
// the staged bundle has it (Plan.Lua); a bundle from before it has none, and
// none of its strategies call it.
const VairLua = "lua/vair.lua"

// Command is what the service knows when it builds the line: the planned
// preset, the capture ports, and the exclusion filter from ExcludeFilter.
type Command struct {
	// Plan is the preset resolved against the user's choice (PlanPreset):
	// already gated, each group with the hostlists the service gives it. WHICH
	// sites the bypass applies to is the user's selection, not the preset's to
	// decide, so the hostlists come from the plan and a preset's own --hostlist
	// is dropped (see serviceHostlist). A site group always has a hostlist; a
	// game group has none — it selects by port and protocol, because its
	// packets carry no host name.
	Plan Plan
	// TCPPorts and UDPPorts are the capture ports. Empty TCPPorts defaults to
	// 80 and 443; empty UDPPorts to 443.
	TCPPorts []int
	UDPPorts []int
	// Exclude is an ExcludeFilter or CaptureFilter result, or "" for none.
	Exclude string
	// Handshakes is CaptureFilter's capture of the UDP VPN servers' handshakes,
	// put in as one more --wf-raw-part; "" for none.
	Handshakes string
}

// ownedGlobal reports the service-owned globals that a preset must not set for
// itself; the builder drops them from the preset.
func ownedGlobal(name string) bool {
	switch name {
	case "--lua-init", "--wf-tcp-out", "--wf-udp-out":
		return true
	}
	return false
}

// serviceHostlist reports the include-hostlist options the service owns: which
// sites the bypass applies to is the user's selection, attached by the service
// to every profile, not the preset's to pick — so a preset's own --hostlist,
// --hostlist-domains, --ipset and --ipset-ip are dropped, the way --lua-init
// and the --wf-* globals are.
// The exclude forms (--hostlist-exclude*) stay: narrowing a strategy is the
// preset's business. Applies to both engines.
func serviceHostlist(name string) bool {
	return name == "--hostlist" || name == "--hostlist-domains" || name == "--ipset" || name == "--ipset-ip"
}

// hostlistArgs turns the service's chosen hostlists into --hostlist options.
// Each value is a path the service controls — a bundle list, or the runtime file
// of the user's own domains — not a preset value, so it is not gated here.
func hostlistArgs(hostlists []string) []string {
	args := make([]string, 0, len(hostlists))
	for _, h := range hostlists {
		args = append(args, "--hostlist="+h)
	}
	return args
}

// assemble turns a plan's groups into the profiles of the command line, in the
// preset's order: each group through strip, its hostlists into every one of its
// profiles, and a --new between groups where the previous one did not end on
// one.
func assemble(groups []Group, strip func([]string) []string) []string {
	var out []string
	for _, g := range groups {
		inject := hostlistArgs(g.Hostlists)
		for _, f := range g.Ipsets {
			inject = append(inject, "--ipset="+f)
		}
		out = joinProfiles(out, injectPerProfile(strip(g.Args), inject))
	}
	return out
}

// blobArgsOf is the plan's --blob options, gated by ParsePreset; a --blob left
// in a group (a plan built by hand) is moved up with them.
func blobArgsOf(p Plan) []string {
	out := append([]string{}, p.Blobs...)
	for _, g := range p.Groups {
		for _, a := range g.Args {
			if strings.HasPrefix(a, "--blob=") {
				out = appendOnce(out, a)
			}
		}
	}
	return out
}

// injectPerProfile appends inject to the end of every profile in preset. A
// hostlist attaches only to the profile it sits in — zapret starts each profile
// fresh at --new and carries nothing across — so scoping every profile to the
// same selection means putting the options into each one, not once at the front.
func injectPerProfile(preset, inject []string) []string {
	if len(inject) == 0 {
		return preset
	}
	out := make([]string, 0, len(preset)+len(inject)*2)
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			out = append(out, cur...)
			out = append(out, inject...)
			cur = nil
		}
	}
	for _, t := range preset {
		if t == "--new" || strings.HasPrefix(t, "--new=") {
			flush()
			out = append(out, t)
			continue
		}
		cur = append(cur, t)
	}
	flush()
	return out
}

// BuildWinwsArgs returns winws2's argv (no program name). The result is ready
// to hand to the process launcher; the service adds nothing to it but the path
// to winws2 and the working directory (the bundle).
func BuildWinwsArgs(c Command) ([]string, error) {
	tcpBase := c.TCPPorts
	if len(tcpBase) == 0 {
		tcpBase = []int{80, 443}
	}
	udpBase := c.UDPPorts
	if len(udpBase) == 0 {
		udpBase = []int{443}
	}

	// Pull the preset's own inline --wf-raw-filter out so it can be merged into
	// one filter, and its --wf-raw-part captures up with the service's ports;
	// drop the globals the service owns and the blobs, which go in front of the
	// profiles.
	var presetFilter string
	var rawParts []string
	strip := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, a := range in {
			name, value, _ := strings.Cut(a, "=")
			switch {
			case name == "--wf-raw-filter":
				if value != "" && presetFilter == "" {
					presetFilter = value
				}
			case name == "--wf-raw-part":
				// A capture by content (STUN, Discord's voice) a section adds;
				// combined by OR with the ports, still under the exclusion.
				if value != "" {
					rawParts = appendOnce(rawParts, a)
				}
			case ownedGlobal(name), serviceHostlist(name), name == "--blob":
				// dropped: the service sets these, or they are moved up
			default:
				out = append(out, a)
			}
		}
		return out
	}
	profiles := assemble(c.Plan.Groups, strip)
	blobs := blobArgsOf(c.Plan)

	// The capture: the service's ports plus whatever the profiles filter on —
	// but for the groups captured by their handshake (Group.ByHandshake), which
	// the service's own raw part takes.
	ftcp, fudp := planFilterPorts(c.Plan)
	tcp := MergePorts(Ports(tcpBase...), ftcp)
	udp := MergePorts(Ports(udpBase...), fudp)

	args := make([]string, 0, len(StandardLua)+len(c.Plan.Lua)+len(blobs)+len(c.Plan.Globals)+len(rawParts)+4+len(profiles))
	for _, lua := range append(append([]string{}, StandardLua...), c.Plan.Lua...) {
		args = append(args, "--lua-init=@"+lua)
	}
	args = append(args, blobs...)
	args = append(args, c.Plan.Globals...)
	args = append(args, "--wf-tcp-out="+PortList(tcp), "--wf-udp-out="+PortList(udp))
	args = append(args, rawParts...)
	if c.Handshakes != "" {
		args = append(args, "--wf-raw-part="+c.Handshakes)
	}

	if f := mergeFilter(presetFilter, c.Exclude); f != "" {
		args = append(args, "--wf-raw-filter="+f)
	}
	args = append(args, profiles...)
	if !hasProfile(args) {
		return nil, fmt.Errorf("preset defines no profile (no --new)")
	}
	return args, nil
}

// joinProfiles appends one group's profiles after another's, putting the --new
// between them that starts a fresh profile when the first does not already end
// on one — without it the second group's first options would land in the first
// group's last profile, hostlist and all.
func joinProfiles(first, next []string) []string {
	if len(next) == 0 {
		return first
	}
	out := append([]string{}, first...)
	if n := len(out); n > 0 && out[n-1] != "--new" && !strings.HasPrefix(out[n-1], "--new=") {
		out = append(out, "--new")
	}
	return append(out, next...)
}

// mergeFilter combines the preset's inline filter with the service's exclusion.
// Either may be empty; when both are present they are ANDed, so the exclusion
// always holds.
func mergeFilter(preset, exclude string) string {
	switch {
	case preset == "":
		return exclude
	case exclude == "":
		return preset
	default:
		return "(" + preset + ") and " + exclude
	}
}

// hasProfile reports whether the args contain at least one profile separator.
// winws2 with no --new has no strategy to apply; a bundle that produced this is
// malformed, and starting the engine on it would intercept and do nothing.
func hasProfile(args []string) bool {
	for _, a := range args {
		if a == "--new" || strings.HasPrefix(a, "--new=") {
			return true
		}
	}
	return false
}

// ── nfqws2 (Linux) ───────────────────────────────────────────────────────────
//
// nfqws2 is the Linux twin of winws2: the same Lua desync engine and the same
// strategy options (--filter-*, --lua-desync, --new), so a preset is shared
// across both. What differs is the capture layer. winws2 captures with
// WinDivert and takes the --wf-* options; nfqws2 reads packets from an nfqueue
// and takes --qnum, while the firewall rules (nftables, set up by the Linux
// service) decide WHAT reaches that queue and keep nfqws2's own re-injected
// packets out — the job ExcludeFilter does inside winws2's command line.
//
// So this builder adds the standard Lua and the queue number in front of the
// preset, and drops the globals that are the service's (--lua-init, --qnum) or
// WinDivert's (every --wf-*), which nfqws2 does not understand. The runtime
// --uid and --fwmark are the service's to add when it launches the process.

// NfqwsCommand is what the Linux service knows when it builds nfqws2's line: the
// planned preset and the nfqueue number its firewall rules feed.
type NfqwsCommand struct {
	// Plan: see Command.Plan.
	Plan Plan
	// QueueNum is the nfqueue the nftables rules send the captured traffic to.
	QueueNum int
}

// BuildNfqwsArgs returns nfqws2's argv (no program name, and without the runtime
// --uid/--fwmark the service adds): the standard Lua, the queue number, then the
// preset's strategy with the service- and WinDivert-owned globals removed.
func BuildNfqwsArgs(c NfqwsCommand) ([]string, error) {
	if c.QueueNum < 0 || c.QueueNum > 65535 {
		return nil, fmt.Errorf("nfqueue number %d is out of range", c.QueueNum)
	}
	strip := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, a := range in {
			name, _, _ := strings.Cut(a, "=")
			if name == "--lua-init" || name == "--qnum" || strings.HasPrefix(name, "--wf-") || serviceHostlist(name) || name == "--blob" {
				// --lua-init/--qnum are the service's; --wf-* are WinDivert-only and
				// mean nothing to nfqws2; the include-hostlist is the user's selection,
				// which the service attaches (see serviceHostlist); the blobs are
				// moved in front of the profiles.
				continue
			}
			out = append(out, a)
		}
		return out
	}
	profiles := assemble(c.Plan.Groups, strip)
	blobs := blobArgsOf(c.Plan)
	args := make([]string, 0, len(StandardLua)+len(c.Plan.Lua)+len(blobs)+len(c.Plan.Globals)+1+len(profiles))
	for _, lua := range append(append([]string{}, StandardLua...), c.Plan.Lua...) {
		args = append(args, "--lua-init=@"+lua)
	}
	args = append(args, blobs...)
	args = append(args, c.Plan.Globals...)
	args = append(args, "--qnum="+strconv.Itoa(c.QueueNum))
	args = append(args, profiles...)
	if !hasProfile(args) {
		return nil, fmt.Errorf("preset defines no profile (no --new)")
	}
	return args, nil
}

// PlanCapturePorts is what the firewall rules that feed nfqws2 must queue by
// port for a plan: the defaults every run captures plus the ports its profiles
// filter on, but for the groups captured by their handshake
// (Group.ByHandshake), which have rules of their own. winws2 is told the same
// thing in its own argv (--wf-*-out); on Linux the capture lives in nftables,
// so the service asks for it here.
func PlanCapturePorts(p Plan) (tcp, udp []PortRange) {
	ftcp, fudp := planFilterPorts(p)
	return MergePorts(Ports(80, 443), ftcp), MergePorts(Ports(443), fudp)
}

// planFilterPorts collects the ports the plan's groups filter on, leaving out
// the groups captured by their handshake. The builders' stripping drops no
// filter, so the groups' own arguments say it.
func planFilterPorts(p Plan) (tcp, udp []PortRange) {
	for _, g := range p.Groups {
		if g.ByHandshake {
			continue
		}
		t, u := FilterPorts(g.Args)
		tcp, udp = append(tcp, t...), append(udp, u...)
	}
	return tcp, udp
}
