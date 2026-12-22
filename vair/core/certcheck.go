package core

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"vair/internal/link"
	"vair/internal/logbuf"

	"vair/internal/enginecfg"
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
// sing-box (EngineForNode), and on xray the field is never written.

// certCheckLabel is how a node's certificate is checked, for the session
// panel: "" for a node with no TLS of its own to check.
func certCheckLabel(n *link.Node) string {
	if n == nil {
		return ""
	}
	pin, name, insecure, tls := "", "", false, false
	switch n.Kind {
	case link.KindVLESS:
		if p := n.Vless; p != nil {
			if p.Security == "reality" {
				return "REALITY key"
			}
			tls, insecure, pin, name = p.Security == "tls", p.AllowInsecure, p.PinnedCertSHA256, p.VerifyCertName
		}
	case link.KindTrojan:
		if p := n.Trojan; p != nil {
			if p.Security == "reality" {
				return "REALITY key"
			}
			tls, insecure, pin, name = p.Security == "tls", p.AllowInsecure, p.PinnedCertSHA256, p.VerifyCertName
		}
	case link.KindVMess:
		if p := n.Vmess; p != nil {
			tls, insecure, pin, name = p.Security == "tls", p.AllowInsecure, p.PinnedCertSHA256, p.VerifyCertName
		}
	case link.KindHTTP, link.KindSOCKS:
		if p := n.Proxy; p != nil {
			tls, insecure = p.TLS, p.AllowInsecure
		}
	case link.KindHysteria2:
		if p := n.Hysteria2; p != nil {
			tls, insecure, pin = true, p.Insecure, p.PinSHA256
		}
	case link.KindTUIC:
		if p := n.TUIC; p != nil {
			tls, insecure = true, p.Insecure
		}
	case link.KindAnyTLS:
		if p := n.AnyTLS; p != nil {
			tls, insecure = true, p.Insecure
		}
	case link.KindHysteria:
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
	case insecure && enginecfg.EngineForNode(n) != "xray":
		// Only where it is honoured. A configuration that asks for no check
		// runs on sing-box when sing-box can carry it (EngineForNode); when it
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
func noteCertCheckOnXray(n *link.Node) {
	if link.SkipsCertCheck(n) && enginecfg.EngineForNode(n) == "xray" {
		vlog("warning", "%s asks for no certificate check (allowInsecure), which xray no longer allows, and its transport runs only on xray — the server's certificate is checked; a self-signed server needs its certificate's SHA-256 in the link (pcs=)", n.Name)
	}
}

// errOtherCertificate is why a test of a pinned configuration failed when the
// server answered with a certificate that is not the pinned one.
var errOtherCertificate = errors.New("the server's certificate is not the one in the link (SHA-256)")

// refusedByPin reports whether xray's output says that. The line is an info
// one, so whoever needs it runs xray at that level.
func refusedByPin(out string) bool {
	return strings.Contains(out, "unrecognized (against pinnedPeerCertSha256)")
}

// serverHasOtherCertificate asks the server of a pinned configuration once more,
// in a test of its own, whether the pin is what stands in the way: the session's
// xray does not say so at the level it runs at. False for one without a pin.
func serverHasOtherCertificate(ctx context.Context, raw string) bool {
	n, err := link.ParseNode(raw)
	if err != nil || link.CertPinOf(n) == "" {
		return false
	}
	return errors.Is(withEngine(ctx, n, pinQuestionTTL, func(ctx context.Context, tr *http.Transport) error {
		_, err := measurePing(ctx, tr)
		return err
	}), errOtherCertificate)
}

// pinQuestionTTL bounds that test: a refused certificate is known within a
// round trip or two.
const pinQuestionTTL = 6 * time.Second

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
	out = logbuf.StripANSI(strings.ReplaceAll(out, "\r", ""))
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
