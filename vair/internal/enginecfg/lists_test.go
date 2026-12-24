package enginecfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestADomainListIsRead(t *testing.T) {
	file := filepath.Join(t.TempDir(), "list.txt")
	text := "\ufeffa.com\r\n# a comment\n! another\n\n*.b.com\n0.0.0.0 c.com # ads\n127.0.0.1\td.com e.com\n  f.com  #note\n#g.com\n"
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(parseDomainListFile(file), " "); got != "a.com b.com c.com d.com e.com f.com" {
		t.Errorf("read %q", got)
	}
}
