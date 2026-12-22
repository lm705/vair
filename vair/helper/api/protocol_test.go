package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

// pipe gives both halves of a conversation over an in-memory buffer.
type rwc struct {
	io.Reader
	io.Writer
}

func (rwc) Close() error { return nil }

func TestRequestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	out := NewConn(rwc{Reader: &buf, Writer: &buf})

	want := &Request{
		ID:       7,
		Op:       OpStartTUN,
		Config:   json.RawMessage(`{"inbounds":[{"type":"tun"}]}`),
		LeaseSec: 30,
	}
	if err := out.WriteRequest(want); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := out.ReadRequest()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got.ID != want.ID || got.Op != want.Op || got.LeaseSec != want.LeaseSec {
		t.Errorf("envelope changed: %+v", got)
	}
	// The config must survive byte for byte: the helper's validator inspects
	// exactly what the GUI sent, not a re-serialised approximation of it.
	if string(got.Config) != string(want.Config) {
		t.Errorf("config changed:\n got %s\nwant %s", got.Config, want.Config)
	}
}

func TestResponseRoundTripAndLogFrame(t *testing.T) {
	var buf bytes.Buffer
	c := NewConn(rwc{Reader: &buf, Writer: &buf})

	if err := c.WriteResponse(&Response{ID: 7, OK: true, Status: &Status{Running: true, Iface: "vair0", PID: 42}}); err != nil {
		t.Fatalf("write: %v", err)
	}
	// An unsolicited log frame carries id 0 — that is what distinguishes it
	// from an answer, and a client that ignores the distinction would match a
	// log line to whatever request it was waiting on.
	if err := c.WriteResponse(&Response{Log: &LogLine{Src: "singbox", Lvl: "info", Text: "started"}}); err != nil {
		t.Fatalf("write log: %v", err)
	}

	first, err := c.ReadResponse()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if first.ID != 7 || !first.OK || first.Status == nil || first.Status.Iface != "vair0" {
		t.Fatalf("unexpected first response: %+v", first)
	}
	second, err := c.ReadResponse()
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if second.ID != 0 || second.Log == nil || second.Log.Text != "started" {
		t.Fatalf("unexpected log frame: %+v", second)
	}
}

// Multiple frames must not run together: one line, one value.
func TestFramesAreOnePerLine(t *testing.T) {
	var buf bytes.Buffer
	c := NewConn(rwc{Reader: &buf, Writer: &buf})
	for i := 1; i <= 3; i++ {
		if err := c.WriteRequest(&Request{ID: uint64(i), Op: OpPing}); err != nil {
			t.Fatal(err)
		}
	}
	if n := bytes.Count(buf.Bytes(), []byte("\n")); n != 3 {
		t.Fatalf("expected 3 lines, got %d in %q", n, buf.String())
	}
	for i := 1; i <= 3; i++ {
		r, err := c.ReadRequest()
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if r.ID != uint64(i) {
			t.Fatalf("out of order: got id %d, want %d", r.ID, i)
		}
	}
}

// A long frame is fine as long as it is under the cap: bufio's internal buffer
// is smaller than MaxFrameBytes, so this also covers the multi-chunk path.
func TestLongFrameUnderTheCapIsAccepted(t *testing.T) {
	var buf bytes.Buffer
	c := NewConn(rwc{Reader: &buf, Writer: &buf})
	big := json.RawMessage(`{"pad":"` + strings.Repeat("x", 200<<10) + `"}`)
	if err := c.WriteRequest(&Request{ID: 1, Op: OpStartTUN, Config: big}); err != nil {
		t.Fatal(err)
	}
	got, err := c.ReadRequest()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got.Config) != len(big) {
		t.Errorf("config truncated: got %d bytes, want %d", len(got.Config), len(big))
	}
}

// And an oversized one is refused rather than allocated. The socket is reachable
// by any process in the installing user's group, so the frame length is
// attacker-controlled input to a process running as root.
func TestOversizedFrameIsRefused(t *testing.T) {
	line := append(bytes.Repeat([]byte("x"), MaxFrameBytes+10), '\n')
	c := NewConn(rwc{Reader: bytes.NewReader(line), Writer: io.Discard})
	if _, err := c.ReadRequest(); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("got %v, want ErrFrameTooLarge", err)
	}
}

// A frame that is not JSON must be an error, not a zero-valued request that the
// helper would then act on.
func TestMalformedFrameIsAnError(t *testing.T) {
	c := NewConn(rwc{Reader: strings.NewReader("not json\n"), Writer: io.Discard})
	if _, err := c.ReadRequest(); err == nil {
		t.Fatal("expected an error for a malformed frame")
	}
}

// A last line without a trailing newline is still a frame — a peer that closes
// straight after writing must not lose its final message.
func TestFinalLineWithoutNewline(t *testing.T) {
	c := NewConn(rwc{Reader: strings.NewReader(`{"id":9,"op":"ping"}`), Writer: io.Discard})
	r, err := c.ReadRequest()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if r.ID != 9 || r.Op != OpPing {
		t.Fatalf("unexpected: %+v", r)
	}
}

func TestCheckProtocol(t *testing.T) {
	if err := CheckProtocol(ProtocolVersion); err != nil {
		t.Errorf("matching version should be fine, got %v", err)
	}
	cases := []struct {
		name string
		v    int
		want string
	}{
		{"missing", 0, "reinstall"},
		{"newer helper", ProtocolVersion + 1, "update the app"},
	}
	// An older-but-present version only exists once we are past version 1;
	// until then ProtocolVersion-1 is 0, which is the "missing" case above.
	if ProtocolVersion > 1 {
		cases = append(cases, struct {
			name string
			v    int
			want string
		}{"older helper", ProtocolVersion - 1, "reinstall the helper"})
	}
	for _, tc := range cases {
		err := CheckProtocol(tc.v)
		if err == nil {
			t.Errorf("%s: expected an error", tc.name)
			continue
		}
		// The point of these messages is that they say what to DO.
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %q does not tell the user to %q", tc.name, err, tc.want)
		}
	}
}

func TestTUNAddrs(t *testing.T) {
	var got []string
	for _, a := range TUNAddrs() {
		got = append(got, a.String())
	}
	want := []string{"172.19.0.1", "172.19.0.2", "fdfe:dcba:9876::1", "fdfe:dcba:9876::2"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("TUNAddrs = %v, want %v", got, want)
	}
}

func TestNegotiateProtocol(t *testing.T) {
	for _, c := range []struct{ theirs, want int }{
		{0, ProtocolVersion},                      // an app too old to say: it reads the truth
		{MinProtocolVersion - 1, ProtocolVersion}, // older than we serve
		{5, 5}, // 2.7.x
		{ProtocolVersion, ProtocolVersion},
		{ProtocolVersion + 1, ProtocolVersion}, // a newer app: "the helper is older"
	} {
		if got := NegotiateProtocol(c.theirs); got != c.want {
			t.Errorf("NegotiateProtocol(%d) = %d, want %d", c.theirs, got, c.want)
		}
	}
	if RefuseOp(OpDPIStart, 5) == nil || RefuseOp(OpDPIVPNTargets, 6) == nil {
		t.Error("a request newer than the connection's protocol was let through")
	}
	if RefuseOp(OpStartTUN, 5) != nil || RefuseOp(OpDPIStart, 6) != nil || RefuseOp(OpDPIStart, 0) != nil {
		t.Error("a request the connection's protocol has was refused")
	}
}

// An app from before protocol 8 knows only TLS strategies: it is not shown
// the UDP servers' ones, which it would offer for its TLS servers.
func TestDPIManifestForProtocol(t *testing.T) {
	m := &DPIManifest{Version: "v", VPN: []DPIItem{{ID: "split"}, {ID: "tls", Kind: VPNProtoTLS}, {ID: "quic", Kind: VPNProtoQUIC}, {ID: "wg", Kind: VPNProtoWireGuard}}}
	if got := m.ForProtocol(7); len(got.VPN) != 2 || got.VPN[0].ID != "split" || got.VPN[1].ID != "tls" || got.Version != "v" {
		t.Errorf("protocol 7 sees %+v", got)
	}
	if len(m.VPN) != 4 {
		t.Error("ForProtocol changed the manifest it was given")
	}
	if got := m.ForProtocol(ProtocolVersion); len(got.VPN) != 4 {
		t.Errorf("protocol %d sees %+v", ProtocolVersion, got)
	}
	var none *DPIManifest
	if none.ForProtocol(7) != nil {
		t.Error("no manifest became one")
	}
}
