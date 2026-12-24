package configdb

import (
	"bytes"
	"fmt"
	"os"
	"testing"
)

// Clearing the connection log clears the file, not only the table: a record of
// when you were connected and to what must not stay readable in configs.db.
func TestAClearedConnectionLogIsGoneFromTheFile(t *testing.T) {
	d, path := testDB(t)
	const marker = "erase-me-server-7f3a"
	for i := 0; i < 40; i++ {
		d.AddSession(Session{StartedAt: int64(1_700_000_000 + i), Seconds: 60, Name: fmt.Sprintf("%s-%d", marker, i), Mode: "tun", Reason: "disconnected"}, 100)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(marker)) {
		t.Fatal("the rows are not in the file to begin with — nothing to test")
	}
	d.ClearSessions()
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(marker)) {
		t.Fatal("the cleared connection log is still readable in the database file")
	}
}
