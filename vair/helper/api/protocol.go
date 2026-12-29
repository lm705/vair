// Package api is the contract between the unprivileged GUI and the privileged
// helper that runs TUN mode. It is imported by BOTH, which is the whole point:
// the wire format cannot drift between the two halves if there is only one
// definition of it.
//
// It deliberately imports nothing of vair/core. The helper runs as root, and
// every package it links is code running as root — the app's config store,
// SQLite driver and HTTP clients have no business there.
package api

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// ProtocolVersion is bumped whenever the meaning of a field changes.
//
// It exists because GUI and helper are updated separately and WILL disagree: an
// app update replaces the binary the user runs while the installed service
// keeps running the old code until it is reinstalled. Without a version, that
// mismatch shows up as a request the helper half-understands. With one, it
// shows up as a message telling the user to reinstall the helper.
const ProtocolVersion = 9

// Protocol 4: the kill-switch follows the session on Linux as it does on
// Windows — kill_switch turns it on or off for the running tunnel, and a stop
// can hand it to the next tunnel (keep_block) instead of taking it down.
//
// Protocol 5: the helper exists on Windows too, as a service the app talks to
// over a named pipe (PipeName). Four requests are added for what the Windows
// app used to do itself with administrator rights — the persistent block, the
// proxy kill-switch's block, the firewall rules for the web interface and the
// LAN-shared proxy, and the state of the blocks — and put_ruleset answers with
// the path it stored the set at. Linux answers the new requests with an error;
// its app never sends them.
//
// Protocol 6: the DPI-bypass engine (winws2 on Windows, nfqws2 on Linux) runs
// under the helper, independently of a tunnel. put_dpi_bundle hands over the
// signed set of presets, Lua and domain lists; the helper verifies the
// signature and the SHA-256s itself and unpacks it into a directory it owns.
// dpi_start names a preset the bundle defines, the services (bundle-defined
// domain sets) and the user's own domains; the helper builds winws2's command
// line from the preset, allowing only a fixed set of options and only paths
// inside the bundle — a caller in the right group is authenticated, not trusted,
// exactly as for a tunnel config. dpi_stop ends it, dpi_status reports it. The
// app never sends the engine arbitrary arguments, a working directory or its
// own Lua.
//
// Protocol 7: the bypass also acts on the VPN servers' own TLS handshake.
// dpi_start may carry a strategy from the bundle's "vpn" list and the servers
// it applies to (Request.VPN) — addresses, ports and server names, which the
// helper checks and writes into files it owns; the engine's first profile
// matches only those. dpi_vpn_targets replaces the servers of a running engine
// without a restart, when the new ones need no port the engine does not
// already capture. Either the sites or the VPN servers may be empty, not both.
//
// Protocol 8: the VPN servers' bypass also acts on servers over UDP — the QUIC
// Initial of Hysteria, Hysteria2 and TUIC, and WireGuard's handshake
// initiation. DPIVPN names a strategy for each kind (QUIC, WireGuard beside the
// TLS one), a target says which kind it is (DPIVPNTarget.Proto) and may carry
// the further ports a server hops between. Only the handshake is acted on, and
// only the handshake is captured: the tunnel's own packets never pass through
// the engine. An app must send UDP servers only to a helper that speaks 8 — a
// helper of 7 would take them for TLS servers. And diagnostics: what the
// service alone can see, for the diagnostics report.
//
// Protocol 9: start_tun may ask that no IPv6 leaves around the tunnel
// (Request.BlockIPv6), with the kill-switch or without it, or that no DNS does
// over IPv6 (Request.HoldIPv6DNS). An older helper would take the request and
// leave that out without a word.

// SocketPath is where the helper listens, and DirPath the directory systemd
// creates for it (RuntimeDirectory=vair, mode 0750, group = the installing
// user's).
//
// Plain constants on purpose — not build flags, not environment overrides.
// A released client once shipped with its service listening on the path its
// test harness used; a socket location is exactly the kind of thing that must
// be impossible to change by accident.
const (
	DirPath    = "/run/vair"
	SocketPath = DirPath + "/helper.sock"
)

// PipeName is where the Windows helper service listens. The same rule: a
// constant, never a setting. Only local clients reach it — the service refuses
// remote ones — and the app checks that the process at the other end is the
// service before it sends anything.
const PipeName = `\\.\pipe\vair-helper`

// ServiceName is the Windows service, as the service manager knows it. The app
// asks the manager for its process id to check the pipe's server against.
const ServiceName = "VairHelper"

// MaxFrameBytes bounds a single frame. Any process in the installing user's
// group can open the socket, so a frame length is attacker-controlled input to
// a root process; a generated sing-box config is a few kilobytes.
//
// The bound is 8 MiB rather than the 1 MiB it started at because put_ruleset
// carries a whole rule-set file: the largest we ship is 580 KiB, base64 makes
// that ~774 KiB, and country lists only grow. The reader cannot know the op
// before it has read the line, so one limit has to cover both. What keeps this
// from being a way to make root allocate freely is not the frame size but
// MaxRuleSetBytes and the helper's per-session budget — /run is a tmpfs, so a
// file written there is RAM.
const MaxFrameBytes = 8 << 20 // 8 MiB

// MaxRuleSetBytes bounds one rule-set file, and MaxRuleSets how many a session
// may stage. Together they cap what a caller can make the helper hold in the
// tmpfs that /run is.
const (
	MaxRuleSetBytes = 4 << 20 // 4 MiB
	MaxRuleSets     = 16
)

// Op is a request verb. Sixteen, and no more without a version bump.
type Op string

const (
	// OpHello must be the first request on a connection. It carries the
	// caller's protocol version and gets the helper's in return.
	OpHello Op = "hello"
	// OpPutRuleSet stages one rule-set file for the tunnel that is about to
	// start.
	//
	// It exists because the two obvious alternatives are both wrong. Pointing
	// the config at the user's own ~/.local/share/vair/rulesets would have root
	// read a file the caller can rewrite at any moment; pointing it at the
	// packaged copies means the country lists in TUN mode are frozen at the
	// release, while proxy mode quietly uses refreshed ones. Sending the bytes
	// over the socket lets the helper own the file it reads — it writes them
	// into its own root-only directory — and the app keeps updating rule-sets
	// the way it always has.
	OpPutRuleSet Op = "put_ruleset"
	// OpStartTUN hands over a sing-box configuration to run. The helper
	// validates it before doing anything with it — a caller in the right group
	// is authenticated, not trusted.
	OpStartTUN Op = "start_tun"
	// OpStop tears the tunnel down: engine, routes, DNS, firewall rules — all
	// but the kill-switch when the request says keep_block (see KeepBlock).
	OpStop Op = "stop"
	// OpKillSwitch puts the kill-switch up or takes it down for the running
	// tunnel (protocol 4). With no tunnel running it can only take one down —
	// a block kept for a successor that is not coming.
	OpKillSwitch Op = "kill_switch"
	// OpStatus reports what is running now.
	OpStatus Op = "status"
	// OpPing renews the lease. A GUI that hangs or is killed stops pinging, and
	// the helper tears down rather than leaving a tunnel nobody owns.
	OpPing Op = "ping"

	// Windows only (protocol 5).

	// OpPersistentBlock puts the persistent kill-switch up (Enable) — the
	// block that stays after the tunnel, after the app and after a restart —
	// pointed at the tunnel running now, if any; or takes down every block of
	// ours that holds traffic (Enable false): the persistent set, the session
	// set, and a Windows Firewall block left by a build before 2.7.0.
	OpPersistentBlock Op = "persistent_block"
	// OpSessionBlock puts up (Enable) or takes down the proxy kill-switch's
	// block: the tunnel's policy with no tunnel to let through. It belongs to
	// the connection that asked, and is handed over like the tunnel's — a
	// stop with keep_block, or a dropped connection, leaves it BlockHandoverSec.
	OpSessionBlock Op = "session_block"
	// OpFirewall sets the inbound rules for the web interface (RemotePort) and
	// the LAN-shared proxy (LANHTTPPort, LANSocksPort); 0 removes a rule. The
	// helper names the rules and the programs in them; the client says ports.
	OpFirewall Op = "firewall"
	// OpBlockStatus reports which blocks are standing (Response.Block).
	OpBlockStatus Op = "block_status"

	// The DPI-bypass engine (protocol 6).

	// OpPutDPIBundle stages the signed bundle of presets, Lua and domain lists.
	// Manifest, Sig and Bundle carry it; the helper verifies the signature with
	// its built-in key and every SHA-256 in the manifest before unpacking, and
	// keeps the previous bundle for a rollback.
	OpPutDPIBundle Op = "put_dpi_bundle"
	// OpDPIStart starts the engine: Preset names one the staged bundle defines,
	// Services names bundle-defined domain sets, Domains are the user's own, and
	// GameFilter adds the preset's UDP game section. The helper builds the
	// command line itself — the client cannot pass a path, a working directory
	// or an engine argument of its own.
	OpDPIStart Op = "dpi_start"
	// OpDPIStop ends the engine.
	OpDPIStop Op = "dpi_stop"
	// OpDPIStatus reports whether the engine runs, the preset it runs, and the
	// bundle version (Response.DPI).
	OpDPIStatus Op = "dpi_status"
	// OpDPIManifest returns what the staged bundle offers — its presets and
	// domain sets, by id and display name (Response.DPIManifest) — so the app
	// can let the user pick one. The app has no bundle of its own; the helper
	// owns it, so this is the only way the window learns what is available.
	OpDPIManifest Op = "dpi_manifest"
	// OpDPILists returns the domains of the named services (Request.Services)
	// from the staged bundle's lists (Response.DPILists), so the app can route
	// those sites around the VPN — the bypass acts only on what leaves directly.
	// Ungated like dpi_manifest: the lists are the signed bundle's own, public
	// contents.
	OpDPILists Op = "dpi_lists"
	// OpDPIVPNTargets replaces the VPN servers the running engine's first
	// profile applies to (Request.VPN.Targets; the strategy is ignored). The
	// engine reads the new files without a restart. Refused when the engine runs
	// no VPN strategy, when the list is empty, or when a server needs a port the
	// engine was not started with — the app restarts the engine then.
	OpDPIVPNTargets Op = "dpi_vpn_targets"

	// OpDiagnostics asks what only the service can see, for the diagnostics
	// report: the end of its own log, with the lines about other accounts left
	// out, and the filtering set up by other programs (Windows: the Windows
	// Filtering Platform's providers, sublayers and callouts; Linux: the
	// nftables tables and chains). Read-only.
	OpDiagnostics Op = "diagnostics"

	// OpLookup (Linux) asks a DNS server for the addresses of a VPN server while
	// a kill-switch block stands with no tunnel under it: between two servers the
	// block lets out the helper and nothing else, the app included, and without
	// the next server's address there is no next tunnel. Name is the name,
	// ServerIPs the one DNS server, asked over HTTPS unless PlainDNS is set.
	// Refused with a tunnel up — the app's own question goes through it. An older
	// helper does not know it; its block lets the app ask the router.
	OpLookup Op = "lookup"
)

// Request is one line of JSON from the GUI.
type Request struct {
	// ID correlates a response with its request. Must be non-zero: id 0 is
	// reserved for the helper's unsolicited frames.
	ID uint64 `json:"id"`
	Op Op     `json:"op"`

	// Protocol is set on hello only.
	Protocol int `json:"protocol,omitempty"`

	// Config is the sing-box configuration for start_tun, kept as raw JSON so
	// this package needs no opinion about the engine's schema — the helper's
	// validator is the only thing that inspects it.
	Config json.RawMessage `json:"config,omitempty"`

	// LeaseSec is how long the helper should keep the tunnel up without a ping.
	// Zero means the helper's default; see DefaultLeaseSec.
	LeaseSec int `json:"lease_sec,omitempty"`

	// Name and Data carry one rule-set on put_ruleset. Name is a bare file name
	// — the helper decides the directory, so no request can express a path.
	// Data is base64 on the wire, which encoding/json does for []byte.
	Name string `json:"name,omitempty"`
	Data []byte `json:"data,omitempty"`

	// The kill-switch, on start_tun (protocol 3).
	//
	// The block is the helper's to install, put up with the tunnel and taken
	// down with it: an nftables table on Linux, WFP filters on Windows. (On
	// Windows strict_route was once taken for a kill-switch; it only holds DNS
	// in, which is why the filters exist.)
	//
	// KillSwitch asks for it. AllowLAN keeps private networks reachable, exactly
	// as the routing rules do. ServerIPs are the addresses the engine dials to
	// build the tunnel; they must be allowed out, or the block would cut the
	// connection it is protecting. The app has them already — it resolves the
	// server before connecting so the configuration carries an address rather
	// than a name.
	KillSwitch bool     `json:"kill_switch,omitempty"`
	AllowLAN   bool     `json:"allow_lan,omitempty"`
	ServerIPs  []string `json:"server_ips,omitempty"`

	// KeepBlock, on stop (protocol 4), leaves the kill-switch standing for the
	// tunnel that comes next: a switch to another server is a stop and a start,
	// and between the two the machine had no tunnel and no block. The helper
	// takes it down itself when no tunnel has come within BlockHandoverSec, or
	// when the connection that kept it goes away.
	KeepBlock bool `json:"keep_block,omitempty"`

	// TunnelFollows, on a stop that keeps the block, says that another tunnel
	// starts right after it: name lookups are held for that one (Windows). A
	// helper that does not know it leaves them to fail.
	TunnelFollows bool `json:"tunnel_follows,omitempty"`

	// PlainDNS, on lookup, asks over plain DNS on port 53 — for a server the app
	// has found not to answer over HTTPS.
	PlainDNS bool `json:"plain_dns,omitempty"`

	// IPv6Around, on start_tun (protocol 5, Windows), leaves IPv6 outside the
	// session block: the user sent IPv6 around the tunnel, and blocking it
	// would take away what they chose to keep. DNS on port 53 stays held in.
	IPv6Around bool `json:"ipv6_around,omitempty"`

	// BlockIPv6, on start_tun (protocol 9), keeps IPv6 from leaving around the
	// tunnel for as long as it is up, whatever KillSwitch says: the tunnel
	// refuses what comes into it, and this is for programs bound to a physical
	// interface and for the engine's questions to the system's DNS servers. The
	// local network and ServerIPs stay reachable.
	BlockIPv6 bool `json:"block_ipv6,omitempty"`

	// HoldIPv6DNS, on start_tun (protocol 9, Linux), refuses DNS on port 53 over
	// IPv6 to everything but the engine: with IPv6 sent around the tunnel, a
	// question asked over it does not come in to be answered there. On Windows
	// the engine's own filters refuse it.
	HoldIPv6DNS bool `json:"hold_ipv6_dns,omitempty"`

	// Enable turns persistent_block and session_block on or off.
	Enable bool `json:"enable,omitempty"`

	// The ports of firewall. Each must be 1024–65535, or 0 to remove the rule.
	RemotePort   int `json:"remote_port,omitempty"`
	LANHTTPPort  int `json:"lan_http_port,omitempty"`
	LANSocksPort int `json:"lan_socks_port,omitempty"`

	// put_dpi_bundle (protocol 6). Manifest is the manifest JSON exactly as it
	// was signed — the helper verifies Sig (base64 Ed25519) over these bytes,
	// then checks the archive against the SHA-256 the manifest carries. Bundle
	// is the gzip+tar archive, base64 on the wire like Data.
	Manifest []byte `json:"manifest,omitempty"`
	Sig      string `json:"sig,omitempty"`
	Bundle   []byte `json:"bundle,omitempty"`

	// dpi_start (protocol 6). Preset is the id of a preset the staged bundle
	// defines. Services are ids of bundle-defined domain sets; Domains are the
	// user's own host names. GameFilter turns on the preset's UDP game section.
	// None of these can express a path or an engine argument — the helper maps
	// each id to a file in the bundle it controls, and validates every domain.
	Preset     string   `json:"preset,omitempty"`
	Services   []string `json:"services,omitempty"`
	Domains    []string `json:"domains,omitempty"`
	GameFilter bool     `json:"game_filter,omitempty"`
	// Subnets are ids of bundle-defined IP sets, for the presets' "#@ipset"
	// profiles. Older helpers ignore it.
	Subnets []string `json:"subnets,omitempty"`
	// VPN is the bypass for the VPN servers' handshake (protocol 7), on
	// dpi_start and dpi_vpn_targets. Nil means none.
	VPN *DPIVPN `json:"vpn,omitempty"`
}

// DPIVPN names strategies from the bundle's "vpn" list and the servers they
// apply to. Nothing here is a path or an engine argument: the helper maps each
// id to a bundle file and writes the servers into files of its own. Strategy is
// for the servers with a TLS handshake over TCP; QUIC and WireGuard (protocol
// 8) for the UDP ones. An empty id is no bypass for that kind of server, and a
// target of a kind with no strategy is refused.
type DPIVPN struct {
	Strategy  string         `json:"strategy,omitempty"`
	QUIC      string         `json:"quic,omitempty"`
	WireGuard string         `json:"wireguard,omitempty"`
	Targets   []DPIVPNTarget `json:"targets,omitempty"`
}

// The kinds of VPN server (DPIVPNTarget.Proto) and of VPN strategy
// (DPIItem.Kind): what the handshake the bypass acts on is.
const (
	// VPNProtoTLS: a TLS ClientHello over TCP — VLESS, Trojan, VMess with TLS
	// or REALITY, an HTTPS proxy, AnyTLS. The empty Proto means this too.
	VPNProtoTLS = "tls"
	// VPNProtoQUIC: a QUIC Initial over UDP — Hysteria, Hysteria2, TUIC.
	VPNProtoQUIC = "quic"
	// VPNProtoWireGuard: WireGuard's handshake initiation over UDP.
	VPNProtoWireGuard = "wireguard"
)

// DPIVPNTarget is one VPN server: the address and TCP port the engine dials,
// and the server name its TLS handshake carries (Reality's mask name, or the
// TLS server name) — empty when the configuration does not say, and then the
// server is matched by its address alone.
type DPIVPNTarget struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
	SNI  string `json:"sni,omitempty"`
	// Proto is the kind of server (VPNProto*; protocol 8), empty for TLS. A
	// UDP server is matched by its address and ports alone and carries no SNI.
	Proto string `json:"proto,omitempty"`
	// Ports are the further ports a UDP server answers on, beside Port — what
	// Hysteria hops between, written as its links write it: "20000-30000,443"
	// (protocol 8). At most MaxVPNPortRanges entries.
	Ports string `json:"ports,omitempty"`
}

// MaxVPNTargets bounds the servers one request may carry: every configuration
// of a large subscription, resolved, with room to spare.
const MaxVPNTargets = 4096

// MaxVPNPortRanges bounds the port ranges of one server: Hysteria's hopping is a
// range or a few, never dozens.
const MaxVPNPortRanges = 16

// MaxVPNUDPServers bounds the distinct addresses of the UDP servers one request
// may carry. Unlike a TLS server's, a UDP server's address goes into the
// engine's capture itself — on Windows into WinDivert's filter, whose length is
// limited (zapret.ExcludeLimit) — so that only its handshake is taken and the
// tunnel's own packets never pass through the engine.
const MaxVPNUDPServers = 16

// AccountVar is the variable the Linux unit's drop-in names the account in: the
// uid the service was installed for, and the only one it serves beside root.
const AccountVar = "VAIR_HELPER_UID"

// BlockHandoverSec is how long a kept block waits for the next tunnel — the
// same grace the Windows block has (tunnelHandoverGrace in core).
const BlockHandoverSec = 20

// MaxServerIPs bounds the allow-list. A chain is a hop each; nobody has more.
const MaxServerIPs = 8

// The tunnel interface's own prefixes — the app gives the TUN adapter an
// address in each (enginecfg's tunAddress4 and IPv6TunAddress). A packet that
// carries one of their addresses is inside the tunnel: a program's connection
// on its way into the engine's own network stack, or the engine's answer on its
// way back. The DPI bypass must never change such a packet: the engine's stack
// is not the server, and it takes a fake the server would have dropped (a
// TCP-MD5 option, a short TTL) for data — so a connection the tunnel carries
// on, or the engine's own connection to the VPN server in TUN mode, went
// out with the fake in it. The bypass acts where the packet leaves the machine,
// on the real adapter, and only there.
const (
	TUNPrefix4 = "172.19.0.0/30"
	TUNPrefix6 = "fdfe:dcba:9876::/126"
)

// TUNAddrs are the addresses in those prefixes anything is sent from or to:
// the interface itself and its peer, on both sides.
func TUNAddrs() []netip.Addr {
	var out []netip.Addr
	for _, s := range []string{TUNPrefix4, TUNPrefix6} {
		p := netip.MustParsePrefix(s).Masked()
		first := p.Addr().Next()
		out = append(out, first, first.Next())
	}
	return out
}

// RuleSetDir is where staged rule-sets land. Inside DirPath, which root owns,
// and the one part of it a configuration may name.
const RuleSetDir = DirPath + "/rulesets"

// RuleSetPath is the path a config should reference for a staged set.
func RuleSetPath(name string) string { return RuleSetDir + "/" + name }

// MaxBundleBytes bounds the DPI bundle archive one put_dpi_bundle may carry.
// base64 makes it ~1.33×, which must still fit MaxFrameBytes with the manifest
// and signature beside it; the presets, Lua and lists together are well under
// this.
const MaxBundleBytes = 4 << 20 // 4 MiB

// MaxDPIDomains bounds the user's own domain list for dpi_start, and
// MaxDPIServices the bundle-defined sets one start may name. A domain list far
// larger than this is a list the user should be shipping as a service, not
// typing in.
const (
	MaxDPIDomains  = 10000
	MaxDPIServices = 256
)

// Response is one line of JSON from the helper.
//
// A response with ID == 0 is unsolicited. Three kinds: a log line, which is how
// the engine's stderr reaches the app's log panel in the same shape it arrives
// in when the GUI spawns the engine itself; a Status, which the helper sends
// when the tunnel state changes without being asked — an engine that died on its
// own; and a DPI state, sent to the connection that owns the bypass when its
// engine stopped on its own and will not be restarted again. The last two exist
// because the app was otherwise left showing a connection, or a bypass, that had
// already ended, and a log line is not something a client should have to parse
// to learn that.
type Response struct {
	ID    uint64 `json:"id"`
	OK    bool   `json:"ok,omitempty"`
	Error string `json:"error,omitempty"`

	// Protocol and Version answer hello.
	Protocol int    `json:"protocol,omitempty"`
	Version  string `json:"version,omitempty"`

	Status *Status  `json:"status,omitempty"`
	Log    *LogLine `json:"log,omitempty"`

	// Path answers put_ruleset (protocol 5): where the helper stored the set,
	// for the configuration to point at. Older helpers leave it empty, and the
	// client falls back to RuleSetPath.
	Path string `json:"path,omitempty"`

	// Block answers block_status, and comes with status.
	Block *BlockState `json:"block,omitempty"`

	// DPI answers dpi_status and dpi_start (protocol 6).
	DPI *DPIState `json:"dpi,omitempty"`

	// DPIManifest answers dpi_manifest: what the staged bundle offers.
	DPIManifest *DPIManifest `json:"dpi_manifest,omitempty"`

	// DPILists answers dpi_lists: service id -> its domains.
	DPILists map[string][]string `json:"dpi_lists,omitempty"`

	// Diagnostics answers diagnostics.
	Diagnostics *Diagnostics `json:"diagnostics,omitempty"`

	// Addresses and NoSuchHost answer a lookup: the addresses found, or the
	// server's word that the name has none.
	Addresses  []string `json:"addresses,omitempty"`
	NoSuchHost bool     `json:"no_such_host,omitempty"`
}

// Diagnostics is what the service adds to a diagnostics report. It names no
// account but the caller's, and that one as "‹you›": the report leaves the
// machine, and other people's sessions on a shared computer are not the
// caller's to send.
type Diagnostics struct {
	// Log is the end of the service's own log, oldest first.
	Log []string `json:"log,omitempty"`
	// LogLeftOut counts the lines left out because they name another account.
	LogLeftOut int `json:"log_left_out,omitempty"`
	// LogError says why there is no log.
	LogError string `json:"log_error,omitempty"`

	// WFP is the Windows Filtering Platform as the service sees it.
	WFP *WFPInventory `json:"wfp,omitempty"`
	// Nftables is `nft list chains` on Linux: every table and chain with its
	// hook and priority, the rules themselves left out.
	Nftables []string `json:"nftables,omitempty"`
	// FilterError says why the filtering could not be read.
	FilterError string `json:"filter_error,omitempty"`
}

// WFPInventory is who has put what into the Windows Filtering Platform:
// counts and names, not the filters' conditions.
type WFPInventory struct {
	Providers []WFPProvider `json:"providers,omitempty"`
	Sublayers []WFPSublayer `json:"sublayers,omitempty"`
	Callouts  []WFPCallouts `json:"callouts,omitempty"`
}

// WFPProvider is one provider: a program that registered itself.
type WFPProvider struct {
	Name       string `json:"name"`
	Service    string `json:"service,omitempty"`
	Persistent bool   `json:"persistent,omitempty"`
	Filters    int    `json:"filters"`
}

// WFPSublayer is one sublayer with what its filters do. Between sublayers a
// block wins; Weight orders who is asked first.
type WFPSublayer struct {
	Name     string `json:"name"`
	Provider string `json:"provider,omitempty"`
	Weight   uint16 `json:"weight"`
	Filters  int    `json:"filters"`
	// Blocks are blocking filters where programs open connections (ALE
	// connect) or accept them (ALE receive/accept).
	BlocksOut int `json:"blocks_out,omitempty"`
	BlocksIn  int `json:"blocks_in,omitempty"`
	// Redirects are filters at the connect- and bind-redirect layers: a
	// program that sends other programs' connections through itself.
	Redirects int `json:"redirects,omitempty"`
	// Callouts are filters that hand packets to a driver to inspect.
	Callouts int `json:"callouts,omitempty"`
}

// WFPCallouts is one provider's callouts: the drivers that look at traffic.
type WFPCallouts struct {
	Provider string   `json:"provider,omitempty"`
	Count    int      `json:"count"`
	Names    []string `json:"names,omitempty"` // a few of them
}

// DPIManifest is the part of the staged bundle the window needs to show: what
// the user can pick. It carries no file paths or checksums — only ids and
// names — so it is safe to hand to the unprivileged app.
type DPIManifest struct {
	// Version is the bundle's version (its date), empty when none is staged.
	Version string `json:"version,omitempty"`
	// Presets are the strategies to choose between; Services and Subnets are
	// the named domain/subnet sets the user can turn on.
	Presets  []DPIItem `json:"presets,omitempty"`
	Services []DPIItem `json:"services,omitempty"`
	Subnets  []DPIItem `json:"subnets,omitempty"`
	// VPN are the strategies for the VPN servers' handshake (protocol 7).
	VPN []DPIItem `json:"vpn,omitempty"`
}

// ForProtocol is the manifest as a connection that agreed on protocol spoken
// sees it. Before protocol 8 every VPN strategy was for TLS servers, and an app
// that old would offer a UDP server's strategy for its TLS ones; it gets the
// TLS strategies alone.
func (m *DPIManifest) ForProtocol(spoken int) *DPIManifest {
	if m == nil || spoken <= 0 || spoken >= 8 {
		return m
	}
	out := *m
	out.VPN = nil
	for _, v := range m.VPN {
		if v.Kind == "" || v.Kind == VPNProtoTLS {
			out.VPN = append(out.VPN, v)
		}
	}
	return &out
}

// DPIItem is one preset, service or subnet set: its id, its display name per
// language, whether it has a UDP game section (presets only), and whether the
// app turns it on by default before the user has chosen (services only).
type DPIItem struct {
	ID      string            `json:"id"`
	Name    map[string]string `json:"name,omitempty"`
	Game    bool              `json:"game,omitempty"`
	Default bool              `json:"default,omitempty"`
	// Group: a preset's origin, for listing (see zapret.Preset.Group).
	Group string `json:"group,omitempty"`
	// IPSet: a preset with profiles for the IP sets.
	IPSet bool `json:"ipset,omitempty"`
	// Check: a service's addresses for the app's preset picker (see
	// zapret.DomSet.Check). Older helpers leave it out.
	Check []string `json:"check,omitempty"`
	// Kind: what kind of VPN server a VPN strategy is for (VPNProto*), empty
	// for TLS (protocol 8; older helpers leave it out, and all theirs are TLS).
	Kind string `json:"kind,omitempty"`
}

// DPIState is what the DPI-bypass engine is doing.
type DPIState struct {
	// Running is whether the engine is up.
	Running bool `json:"running"`
	// Preset is the id it was started with, empty when not running.
	Preset string `json:"preset,omitempty"`
	// BundleVersion is the staged bundle's version (its date), empty when no
	// bundle is staged.
	BundleVersion string `json:"bundle_version,omitempty"`
	// PID of the engine, for the app's process bookkeeping.
	PID int `json:"pid,omitempty"`
	// Conflict names another DPI-bypass tool found running — winws, winws2,
	// GoodbyeDPI, a foreign WinDivert instance — when that is why the engine is
	// not running. Two on the same traffic break each other, so the helper does
	// not start its own beside one.
	Conflict string `json:"conflict,omitempty"`
	// TCPTimestamps says the helper has turned the machine's TCP timestamps on
	// for the running preset (its fakes are fooled with them) and will turn them
	// off again when the engine stops. False when they were on already.
	TCPTimestamps bool `json:"tcp_timestamps,omitempty"`
	// VPN is the strategy the engine runs for the VPN servers with a TLS
	// handshake, VPNQUIC and VPNWireGuard those for the UDP ones (protocol 8);
	// empty when none. VPNTargets is how many servers they apply to.
	VPN          string `json:"vpn,omitempty"`
	VPNQUIC      string `json:"vpn_quic,omitempty"`
	VPNWireGuard string `json:"vpn_wireguard,omitempty"`
	VPNTargets   int    `json:"vpn_targets,omitempty"`
}

// BlockState is which of the blocks that hold traffic are standing (Windows).
type BlockState struct {
	// Persistent is the set that outlives the tunnel and the app; Known is
	// false when the filtering engine could not be asked.
	Persistent bool `json:"persistent"`
	Known      bool `json:"known"`
	// Session is a block held for a session — the tunnel's, or the proxy
	// kill-switch's — including one waiting out a hand-over.
	Session bool `json:"session"`
	// Legacy is a Windows Firewall block of the kind builds before 2.7.0 put
	// up, with evidence that it was ours.
	Legacy bool `json:"legacy,omitempty"`

	// Lookups: while the block stands with no tunnel under it, the helper asks
	// for a VPN server's address (OpLookup). An older helper leaves it out.
	Lookups bool `json:"lookups,omitempty"`
}

// Status is what the helper is doing right now.
type Status struct {
	Running bool `json:"running"`
	// Iface is the tunnel interface, empty when nothing is running.
	Iface string `json:"iface,omitempty"`
	// PID of the engine, for the app's own process bookkeeping.
	PID int `json:"pid,omitempty"`
	// UptimeSec since the tunnel came up.
	UptimeSec int64 `json:"uptime_sec,omitempty"`
	// LeaseExpiresInSec is how long the tunnel survives without another ping.
	LeaseExpiresInSec int `json:"lease_expires_in_sec,omitempty"`
	// Mine says the tunnel belongs to the connection that asked; Owner names
	// the account whose session holds it, for a client that does not
	// (protocol 5, Windows: one tunnel per machine, several users).
	Mine  bool   `json:"mine,omitempty"`
	Owner string `json:"owner,omitempty"`
	// BlockError and IPv6Error, in the answer to start_tun, are why the block
	// asked for with KillSwitch or BlockIPv6 is not up with the tunnel
	// (Windows; on Linux such a start fails). A helper from before them only
	// logs it.
	BlockError string `json:"block_error,omitempty"`
	IPv6Error  string `json:"ipv6_error,omitempty"`
}

// LogLine mirrors the shape the app's log panel already consumes.
type LogLine struct {
	// Src is "singbox" or "helper".
	Src  string `json:"src"`
	Lvl  string `json:"lvl"`
	Text string `json:"text"`
}

// DefaultLeaseSec is how long a tunnel outlives the last ping. Long enough to
// ride out a stalled GUI, short enough that a crashed one does not leave the
// machine tunnelled for a coffee break.
const DefaultLeaseSec = 30

// PingIntervalSec is how often the GUI should renew the lease — comfortably
// inside DefaultLeaseSec, so one dropped ping is not a teardown.
const PingIntervalSec = 10

// ErrFrameTooLarge is returned when a peer sends a frame over MaxFrameBytes.
var ErrFrameTooLarge = errors.New("api: frame exceeds the maximum size")

// Conn is one side of a helper connection: newline-delimited JSON, one value
// per line.
//
// Line-delimited JSON rather than length-prefixed frames because both ends have
// encoding/json, the traffic is tiny, and a protocol a human can read off a
// socket with `nc` is a protocol a human can debug at 2am.
type Conn struct {
	rw  io.ReadWriteCloser
	br  *bufio.Reader
	enc *json.Encoder
}

func NewConn(rw io.ReadWriteCloser) *Conn {
	return &Conn{
		rw:  rw,
		br:  bufio.NewReaderSize(rw, 64<<10),
		enc: json.NewEncoder(rw),
	}
}

func (c *Conn) Close() error { return c.rw.Close() }

// WriteRequest and WriteResponse each emit exactly one line.
func (c *Conn) WriteRequest(r *Request) error   { return c.enc.Encode(r) }
func (c *Conn) WriteResponse(r *Response) error { return c.enc.Encode(r) }

// ReadRequest reads one line and decodes it.
func (c *Conn) ReadRequest() (*Request, error) {
	line, err := c.readLine()
	if err != nil {
		return nil, err
	}
	var r Request
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, fmt.Errorf("api: malformed request: %w", err)
	}
	return &r, nil
}

// ReadResponse reads one line and decodes it.
func (c *Conn) ReadResponse() (*Response, error) {
	line, err := c.readLine()
	if err != nil {
		return nil, err
	}
	var r Response
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, fmt.Errorf("api: malformed response: %w", err)
	}
	return &r, nil
}

// readLine returns one frame, refusing anything oversized.
//
// It reads in bounded chunks rather than with bufio.Scanner, whose default
// 64 KiB limit would silently truncate a large config into a parse error, and
// whose grow-to-fit alternative would let a peer decide how much memory a root
// process allocates.
func (c *Conn) readLine() ([]byte, error) {
	var buf []byte
	for {
		chunk, err := c.br.ReadSlice('\n')
		if len(buf)+len(chunk) > MaxFrameBytes {
			return nil, ErrFrameTooLarge
		}
		buf = append(buf, chunk...)
		if err == nil {
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue // a long line: keep going, bounded by the check above
		}
		if errors.Is(err, io.EOF) && len(buf) > 0 {
			// A final line without its newline is still a frame.
			return buf, nil
		}
		return nil, err
	}
}

// MinProtocolVersion is the oldest protocol a helper still answers an app in.
// Protocols 6 to 9 only added requests and fields: nothing an app speaking 5
// sends means anything else now. And 2.7.x, which speaks 5, accepts only a
// helper that answers exactly that — so once a newer Vair had installed its
// service, an older copy could not use TUN at all, and its "Repair" could not
// help: it reinstalls the service it finds, which is the newer one.
const MinProtocolVersion = 5

// NegotiateProtocol is the protocol a helper answers a hello in: the app's own
// when the helper still speaks it, else the helper's own — an app newer than
// the helper then reads "the helper is older" and says to reinstall it, as
// before.
func NegotiateProtocol(theirs int) int {
	if theirs >= MinProtocolVersion && theirs < ProtocolVersion {
		return theirs
	}
	return ProtocolVersion
}

// OpProtocol is the protocol an operation first appeared in, so a helper can
// refuse it on a connection that agreed on an older one; 0 for the operations
// every protocol a helper answers in has.
func OpProtocol(op Op) int {
	switch op {
	case OpPutDPIBundle, OpDPIStart, OpDPIStop, OpDPIStatus, OpDPIManifest, OpDPILists:
		return 6
	case OpDPIVPNTargets:
		return 7
	case OpDiagnostics:
		return 8
	}
	return 0
}

// RefuseOp is the error for an operation newer than the protocol a connection
// agreed on (spoken is 0 before the hello, which every connection begins
// with), or nil.
func RefuseOp(op Op, spoken int) error {
	if need := OpProtocol(op); need > 0 && spoken > 0 && spoken < need {
		return fmt.Errorf("%s needs protocol %d, and this connection speaks %d", op, need, spoken)
	}
	return nil
}

// CheckProtocol compares a peer's version with ours and explains a mismatch in
// terms the user can act on.
//
// A version skew is normal after an app update, not exotic: the new binary
// talks to the service that is still installed. The message has to say what to
// do, because "protocol mismatch" tells a user nothing.
func CheckProtocol(theirs int) error {
	switch {
	case theirs == ProtocolVersion:
		return nil
	case theirs == 0:
		return errors.New("the helper did not report a protocol version — reinstall it")
	case theirs < ProtocolVersion:
		return fmt.Errorf("the installed helper is older than this app (protocol %d, expected %d) — reinstall the helper", theirs, ProtocolVersion)
	default:
		return fmt.Errorf("the installed helper is newer than this app (protocol %d, expected %d) — update the app", theirs, ProtocolVersion)
	}
}
