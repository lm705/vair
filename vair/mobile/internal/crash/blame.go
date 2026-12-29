package crash

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Blame remembers which servers the engines were running with when the library
// crashed. An engine can panic over a server where nobody catches it, and that ends
// the app, tunnel and all. Android starts it again, Auto asks the same servers
// again, and so on: from here on such a server is left alone until the user asks
// for it.
//
// Several servers are tested at a time, and the crash does not say which one it
// was, nor whether it was a server at all. Each of them is a suspect then, and of
// the suspects one is tested at a time, so the next crash tells. One that comes
// through a test is no suspect any more.
type Blame struct {
	mu      sync.Mutex
	journal *os.File          // what is running, for the next start; nil if there is no writing it
	running map[string]int    // by server
	proved  map[string]bool   // of the running ones, those that have answered
	strikes map[string]strike // by server
	file    string            // of the strikes
	version string

	alone sync.Mutex // of the suspect that is tested
}

const (
	journal  = "running.txt"
	suspects = "suspects.json"

	// A server is left alone after so many crashes, no longer apart than that.
	out   = 2
	apart = time.Hour

	// The journal is begun anew when nothing runs and it is longer than this.
	journalKept = 64 << 10
)

// strike is how often a server was there at a crash.
type strike struct {
	Times int       `json:"times"`
	Last  time.Time `json:"last"`
}

type struck struct {
	Version string            `json:"version"` // of Vair: another one has other engines
	Strikes map[string]strike `json:"strikes"`
}

// NewBlame reads what the last start has left in a folder. Crashed is how it ended.
func NewBlame(dir, version string, crashed bool) (*Blame, error) {
	b := &Blame{running: map[string]int{}, proved: map[string]bool{}, strikes: map[string]strike{}, file: filepath.Join(dir, suspects), version: version}
	if text, err := os.ReadFile(b.file); err == nil {
		var was struck
		if json.Unmarshal(text, &was) == nil && was.Version == version && was.Strikes != nil {
			b.strikes = was.Strikes
		}
	}
	path := filepath.Join(dir, journal)
	var err error
	if crashed {
		if there := left(path); len(there) > 0 {
			for _, server := range there {
				b.strike(server, time.Now())
			}
			err = b.save()
		}
	}
	f, opened := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY|os.O_APPEND, 0o600)
	if opened != nil {
		return b, opened
	}
	b.journal = f
	return b, err
}

func (b *Blame) strike(server string, now time.Time) {
	s := b.strikes[server]
	if s.Times < out && now.Sub(s.Last) > apart {
		s.Times = 0
	}
	b.strikes[server] = strike{s.Times + 1, now}
}

// left are the servers the journal of a crashed start has as running. One that had
// proved to work is among them only if there is no other.
func left(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	running, proved := map[string]int{}, map[string]bool{}
	for lines := bufio.NewScanner(f); lines.Scan(); {
		if line := lines.Text(); len(line) > 1 {
			switch s := line[1:]; line[0] {
			case '+':
				running[s]++
			case '=':
				proved[s] = true
			case '-':
				if running[s]--; running[s] <= 0 {
					delete(running, s)
					delete(proved, s)
				}
			}
		}
	}
	var fresh, all []string
	for s := range running {
		all = append(all, s)
		if !proved[s] {
			fresh = append(fresh, s)
		}
	}
	if len(fresh) > 0 {
		return fresh
	}
	return all
}

// name is a server in the files: they need to know it again, and nothing else.
func name(server string) string {
	sum := sha256.Sum256([]byte(server))
	return hex.EncodeToString(sum[:8])
}

// Out says whether a server is left alone.
func (b *Blame) Out(server string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.strikes[name(server)].Times >= out
}

// Count is how many servers are.
func (b *Blame) Count() (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.strikes {
		if s.Times >= out {
			n++
		}
	}
	return n
}

// Retry has a server tried again: the user has asked for it.
func (b *Blame) Retry(server string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := name(server); b.strikes[s].Times >= out {
		b.strikes[s] = strike{out - 1, time.Now()}
		_ = b.save()
	}
}

// Test notes that an engine runs with a server until what it returns is called. It
// waits while another suspect is tested, if this one is a suspect.
func (b *Blame) Test(server string) (over func()) {
	b.mu.Lock()
	suspect := b.strikes[name(server)].Times > 0
	b.mu.Unlock()
	if suspect {
		b.alone.Lock()
	}
	b.Begin(server)
	return func() {
		b.End(server)
		if suspect {
			b.alone.Unlock()
		}
	}
}

// Begin notes that an engine runs with a server, until End.
func (b *Blame) Begin(server string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := name(server)
	b.running[s]++
	b.note("+" + s)
}

// Proved notes that a server that is running has answered. Once is enough: a
// connection says so for as long as it lasts.
func (b *Blame) Proved(server string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := name(server); b.running[s] > 0 && !b.proved[s] {
		b.proved[s] = true
		b.note("=" + s)
	}
}

// End is the end of what Begin has noted, and no crash.
func (b *Blame) End(server string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := name(server)
	b.note("-" + s)
	if b.running[s]--; b.running[s] <= 0 {
		delete(b.running, s)
		delete(b.proved, s)
	}
	if b.strikes[s].Times > 0 {
		delete(b.strikes, s)
		_ = b.save()
	}
	if b.journal != nil && len(b.running) == 0 {
		if i, err := b.journal.Stat(); err == nil && i.Size() > journalKept {
			_ = b.journal.Truncate(0)
		}
	}
}

// note writes a line at once: what a crash leaves is what the system has by then.
func (b *Blame) note(line string) {
	if b.journal != nil {
		_, _ = b.journal.WriteString(line + "\n")
	}
}

func (b *Blame) save() error {
	text, err := json.Marshal(struck{b.version, b.strikes})
	if err != nil {
		return err
	}
	fresh := b.file + ".new"
	if err := os.WriteFile(fresh, text, 0o600); err != nil {
		return err
	}
	return os.Rename(fresh, b.file)
}

// Close lets go of the files.
func (b *Blame) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.journal != nil {
		_ = b.journal.Close()
		b.journal = nil
	}
}
