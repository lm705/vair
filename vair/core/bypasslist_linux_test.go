//go:build linux

package core

import (
	"os"
	"path/filepath"
	"testing"
)

// The addresses in /proc/net/tcp are the socket structure printed as hex, so
// they are little-endian per 32-bit word while the port beside them is not.
// Getting either backwards produces a plausible-looking address rather than an
// error, which is the whole reason this is a function with a test.
func TestProcAddrEndianness(t *testing.T) {
	for _, tc := range []struct {
		field string
		ip    string
		port  int
	}{
		{"0100007F:1F90", "127.0.0.1", 8080},
		{"D5C8B90A:01BB", "10.185.200.213", 443},
		{"00000000:0050", "0.0.0.0", 80},
		// IPv6, four little-endian words: 2a00:1450:4001:0827::200e
		{"00000000000000000000000000000000:0035", "::", 53},
	} {
		ip, port := procAddr(tc.field)
		if ip == nil {
			t.Errorf("%s did not parse", tc.field)
			continue
		}
		if ip.String() != tc.ip || port != tc.port {
			t.Errorf("%s = %s:%d, want %s:%d", tc.field, ip, port, tc.ip, tc.port)
		}
	}
	if ip, _ := procAddr("nonsense"); ip != nil {
		t.Error("nonsense parsed as an address")
	}
}

// A listening socket is not a conversation, and neither is loopback: the table
// answers "what is talking to the internet without going through us".
func TestReadProcNetTCPSkipsWhatIsNotAConversation(t *testing.T) {
	table := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000 100
   1: D5C8B90A:B0F6 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0000 100
   2: D5C8B90A:B0F7 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 67891 1 0000 100
`
	path := filepath.Join(t.TempDir(), "tcp")
	if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	got := readProcNetTCP(path)
	if len(got) != 2 {
		t.Fatalf("%d rows, want the two established ones (the listener is not one)", len(got))
	}
	if got[0].remote.String() != "8.8.8.8" || got[0].port != 443 || got[0].inode != "67890" {
		t.Errorf("row = %s:%d inode %s", got[0].remote, got[0].port, got[0].inode)
	}
	// Loopback is read here and dropped by bypassSkip, which is where the
	// decision belongs — the engines are recognised by name at the same point.
	if !bypassSkip(got[1].remote, "") {
		t.Error("a loopback connection counts as going around us")
	}
	if !bypassSkip(got[0].remote, "sing-box") {
		t.Error("the engine's own connection counts as a leak")
	}
	if bypassSkip(got[0].remote, "firefox") {
		t.Error("an ordinary program's connection was skipped")
	}
}
