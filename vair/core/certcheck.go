package core

import (
	"regexp"
	"strings"
	"sync"
)

// How a configuration has the server's certificate checked.
//
// Three answers exist in the links in circulation: the usual check against the
// system's trusted authorities, a pin (pcs= — the SHA-256 of the one
// certificate the server must present, self-signed or not), and no check at all
// (allowInsecure=1). xray 26 dropped the third: a configuration carrying it
// stops xray before it starts, with a line about its own config parser, so
// every such configuration failed to connect, test or take part in AUTO.
// sing-box still has it. So a configuration that asks for no check runs on
// sing-box (engineForNode), and on xray the field is never written.

// skipsCertCheck reports whether a node asks for its server's certificate not
// to be checked and gives nothing to check it against instead.
func skipsCertCheck(n *Node) bool {
	if n == nil {
		return false
	}
	if sp := n.stream(); sp != nil {
		return sp.Security == "tls" && sp.AllowInsecure && sp.PinnedCertSHA256 == "" && sp.VerifyCertName == ""
	}
	if n.Kind == KindHTTP || n.Kind == KindSOCKS {
		p := n.Proxy
		return p != nil && p.TLS && p.AllowInsecure
	}
	return false
}

// certPinOf is the node's pcs= value, or "".
func certPinOf(n *Node) string {
	if sp := n.stream(); sp != nil {
		return sp.PinnedCertSHA256
	}
	return ""
}

// validCertPins accepts what xray takes for pinnedPeerCertSha256: one or more
// SHA-256 hashes in hexadecimal, comma-separated, with or without colons
// between the bytes. Base64 — which some panels write — is refused by xray,
// so it is refused here, where the reason can be said.
func validCertPins(s string) bool {
	parts := strings.Split(s, ",")
	for _, p := range parts {
		h := strings.ReplaceAll(strings.TrimSpace(p), ":", "")
		if len(h) != 64 {
			return false
		}
		for _, c := range h {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return len(parts) > 0
}

// certCheckLabel is how a node's certificate is checked, for the session
// panel: "" for a node with no TLS of its own to check.
func certCheckLabel(n *Node) string {
	if n == nil {
		return ""
	}
	pin, name, insecure, tls := "", "", false, false
	switch n.Kind {
	case KindVLESS:
		if p := n.Vless; p != nil {
			if p.Security == "reality" {
				return "REALITY key"
			}
			tls, insecure, pin, name = p.Security == "tls", p.AllowInsecure, p.PinnedCertSHA256, p.VerifyCertName
		}
	case KindTrojan:
		if p := n.Trojan; p != nil {
			if p.Security == "reality" {
				return "REALITY key"
			}
			tls, insecure, pin, name = p.Security == "tls", p.AllowInsecure, p.PinnedCertSHA256, p.VerifyCertName
		}
	case KindVMess:
		if p := n.Vmess; p != nil {
			tls, insecure, pin, name = p.Security == "tls", p.AllowInsecure, p.PinnedCertSHA256, p.VerifyCertName
		}
	case KindHTTP, KindSOCKS:
		if p := n.Proxy; p != nil {
			tls, insecure = p.TLS, p.AllowInsecure
		}
	case KindHysteria2:
		// Its pinSHA256 is read from the link but not handed to the engine
		// (sing-box pins a public key, not a certificate), so it is not
		// claimed here.
		if p := n.Hysteria2; p != nil {
			tls, insecure = true, p.Insecure
		}
	case KindTUIC:
		if p := n.TUIC; p != nil {
			tls, insecure = true, p.Insecure
		}
	case KindAnyTLS:
		if p := n.AnyTLS; p != nil {
			tls, insecure = true, p.Insecure
		}
	case KindHysteria:
		if p := n.Hysteria; p != nil {
			tls, insecure = true, p.Insecure
		}
	}
	switch {
	case !tls:
		return ""
	case pin != "":
		return "pinned (SHA-256)"
	case name != "":
		return "checked against the name in the link"
	case insecure && engineForNode(n) != "xray":
		// Only where it is honoured. A configuration that asks for no check
		// runs on sing-box when sing-box can carry it (engineForNode); when it
		// cannot, it runs on xray, which has no such option and checks the
		// certificate (noteCertCheckOnXray says so in the log).
		return "not checked (allowInsecure)"
	}
	return "checked"
}

// noteCertCheckOnXray says, once per connection, when a configuration asked
// for no certificate check and is getting one anyway: sing-box cannot carry
// its transport, and xray no longer skips the check. A server with a valid
// certificate connects as before; a self-signed one fails the check.
func noteCertCheckOnXray(n *Node) {
	if skipsCertCheck(n) && engineForNode(n) == "xray" {
		vlog("warning", "%s asks for no certificate check (allowInsecure), which xray no longer allows, and its transport runs only on xray — the server's certificate is checked; a self-signed server needs its certificate's SHA-256 in the link (pcs=)", n.Name)
	}
}

// engineErrorText is the error line for an engine that stopped before it was
// ready, from what it printed (engineFailure picks the line that says why).
// The engine's own words, except where they are about a setting the user can
// act on and say so only in the engine's terms.
func engineErrorText(engine, msg string) string {
	if strings.Contains(msg, `"allowInsecure" has been removed`) {
		return allowInsecureRemoved
	}
	return engine + ": " + msg
}

// engineOutput collects what an engine prints while it starts, stdout and
// stderr together — xray says why it stopped ("Failed to start: …") on
// stdout, sing-box on stderr — capped, because an engine can be chatty on
// the way down. Safe for the two copier goroutines exec starts for the two
// streams.
type engineOutput struct {
	mu  sync.Mutex
	buf strings.Builder
	max int
}

func newEngineOutput() *engineOutput { return &engineOutput{max: 16 << 10} }

func (o *engineOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if room := o.max - o.buf.Len(); room > 0 {
		if room > len(p) {
			room = len(p)
		}
		o.buf.Write(p[:room])
	}
	return len(p), nil // a full write, so the pipe copier never blocks
}

func (o *engineOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

var engineLogPrefixRe = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(\.\d+)?\s+)?(\[\w+\]\s+)?`)

// engineFailure is the one line of an engine's startup output that says why
// it stopped: the last "Failed to start" (xray) or FATAL (sing-box) line, or
// else the last line at all, cut down to its last cause. "" for no output.
//
// xray chains causes with " > " — "Failed to start: main: failed to load
// config files: [x.json] > infra/conf: failed to build outbound config with
// tag proxy > infra/conf: vless without TLS … is prohibited" — and the last one
// is the reason; the package it came from ("infra/conf: ") says nothing to
// anyone reading it. sing-box colours its level word even into a pipe.
// The removed-allowInsecure line is kept whole: engineErrorText recognises it.
func engineFailure(out string) string {
	out = stripANSI(strings.ReplaceAll(out, "\r", ""))
	lines := strings.Split(out, "\n")
	pick := ""
	for i := len(lines) - 1; i >= 0; i-- {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		if pick == "" {
			pick = t
		}
		if strings.Contains(t, "Failed to start") || strings.Contains(t, "FATAL") {
			pick = t
			break
		}
	}
	if pick == "" || strings.Contains(pick, `"allowInsecure" has been removed`) {
		return pick
	}
	if i := strings.LastIndex(pick, " > "); i >= 0 {
		pick = pick[i+3:]
	}
	pick = strings.TrimSpace(strings.TrimPrefix(pick, "Failed to start:"))
	pick = strings.TrimSpace(strings.TrimPrefix(pick, "FATAL"))
	pick = engineLogPrefixRe.ReplaceAllString(pick, "")
	// sing-box writes "FATAL[0000] …": the bracketed seconds-since-start.
	if strings.HasPrefix(pick, "[") {
		if j := strings.IndexByte(pick, ']'); j > 0 && strings.Trim(pick[1:j], "0123456789") == "" {
			pick = strings.TrimSpace(pick[j+1:])
		}
	}
	if i := strings.Index(pick, ": "); i > 0 && !strings.Contains(pick[:i], " ") && strings.Contains(pick[:i], "/") {
		pick = pick[i+2:]
	}
	if r := []rune(pick); len(r) > 200 {
		pick = string(r[:200]) + "…"
	}
	return pick
}

// allowInsecureRemoved is what a raw JSON configuration carrying allowInsecure
// gets from xray, in plain words. A fixed phrase: the window translates it.
const allowInsecureRemoved = "xray no longer allows turning off the certificate check (allowInsecure) — pin the certificate instead: pinnedPeerCertSha256 in the configuration"
