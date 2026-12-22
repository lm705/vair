package core

import (
	"bytes"
	"fmt"
	"os"
	"testing"
)

// Clearing the connection log clears the file, not only the table: a record of
// when you were connected and to what must not stay readable in configs.db.
func TestAClearedConnectionLogIsGoneFromTheFile(t *testing.T) {
	s, err := openConfigStore() // under the test root (TestMain)
	if err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()
	const marker = "erase-me-server-7f3a"
	for i := 0; i < 40; i++ {
		s.appendSession(SessionRow{StartedAt: int64(1_700_000_000 + i), Seconds: 60, Name: fmt.Sprintf("%s-%d", marker, i), Mode: "tun", Reason: "disconnected"})
	}
	data, err := os.ReadFile(configDBPath())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(marker)) {
		t.Fatal("the rows are not in the file to begin with — nothing to test")
	}
	s.clearSessions()
	data, err = os.ReadFile(configDBPath())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(marker)) {
		t.Fatal("the cleared connection log is still readable in the database file")
	}
}
