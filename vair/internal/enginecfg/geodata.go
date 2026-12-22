package enginecfg

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// xray's databases of names and addresses. A rule may name a category of one
// (geosite:google, geoip:ru, ext:file.dat:category), and xray does not start on
// a category that is not there: one misspelt line, or a list file that has not
// been downloaded yet, and no connection comes up. So the categories are looked
// up before a rule reaches the configuration.

// geoRef takes a rule entry apart when it names a category: the database's file
// and the category in it, upper case as they are stored. ok is false for an
// entry of any other kind.
func geoRef(entry string) (file, code string, ok bool) {
	v := strings.TrimPrefix(strings.TrimSpace(entry), "!") // "not in"
	lower := strings.ToLower(v)
	switch {
	case strings.HasPrefix(lower, "geosite:"):
		file, code = "geosite.dat", v[len("geosite:"):]
	case strings.HasPrefix(lower, "geoip:"):
		file, code = "geoip.dat", strings.TrimPrefix(v[len("geoip:"):], "!")
	case strings.HasPrefix(lower, "ext:"), strings.HasPrefix(lower, "ext-ip:"), strings.HasPrefix(lower, "ext-domain:"):
		file, code, _ = strings.Cut(v[strings.Index(v, ":")+1:], ":")
		code = strings.TrimPrefix(code, "!")
	default:
		return "", "", false
	}
	code, _, _ = strings.Cut(code, "@") // "google@ads": an attribute, not a category
	return file, strings.ToUpper(strings.TrimSpace(code)), true
}

// geoMissing reports whether entry names a category xray would not find in dir,
// the folder it is pointed at. One of the two databases every copy has being
// unreadable is not an answer: that is left for xray to say.
func geoMissing(dir, entry string) bool {
	file, code, ok := geoRef(entry)
	if !ok || dir == "" {
		return false
	}
	codes, err := geoCodes(geoPath(dir, file))
	if err != nil {
		return file != "geosite.dat" && file != "geoip.dat"
	}
	return !codes[code]
}

// geoPath is where xray looks for a database: the folder it is pointed at, and
// outside Windows the system's own ones after it.
func geoPath(dir, file string) string {
	at := filepath.Join(dir, file)
	if runtime.GOOS == "windows" {
		return at
	}
	for _, d := range []string{dir, "/usr/local/share/xray", "/usr/share/xray", "/opt/share/xray"} {
		if p := filepath.Join(d, file); fileThere(p) {
			return p
		}
	}
	return at
}

func fileThere(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// geoFile is the categories of one database as last read.
type geoFile struct {
	size  int64
	mod   time.Time
	codes map[string]bool
}

var (
	geoMu    sync.Mutex
	geoFiles = map[string]geoFile{}
)

// geoCodes lists the categories of a database, reading it again only after it
// has changed.
func geoCodes(path string) (map[string]bool, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	geoMu.Lock()
	defer geoMu.Unlock()
	if f, ok := geoFiles[path]; ok && f.size == st.Size() && f.mod.Equal(st.ModTime()) {
		return f.codes, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	codes, err := readGeoCodes(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	geoFiles[path] = geoFile{st.Size(), st.ModTime(), codes}
	return codes, nil
}

// readGeoCodes walks a database: a protobuf list whose every entry (field 1)
// begins with its category (field 1 of the entry). What follows the category —
// all of the file's weight — is skipped.
func readGeoCodes(r io.ReadSeeker) (map[string]bool, error) {
	const field1 = 1<<3 | 2 // length-delimited
	codes := map[string]bool{}
	var at int64
	br := bufio.NewReaderSize(nil, 128)
	for {
		if _, err := r.Seek(at, io.SeekStart); err != nil {
			return nil, err
		}
		br.Reset(r)
		head := &countingByteReader{r: br}
		tag, err := binary.ReadUvarint(head)
		if err == io.EOF {
			return codes, nil
		}
		size, err2 := binary.ReadUvarint(head)
		body := head.n
		in, err3 := binary.ReadUvarint(head)
		n, err4 := binary.ReadUvarint(head)
		if err != nil || err2 != nil || err3 != nil || err4 != nil || tag != field1 || in != field1 || n > 256 || n > size {
			return nil, fmt.Errorf("not a list of categories (at %d)", at)
		}
		name := make([]byte, n)
		if _, err := io.ReadFull(br, name); err != nil {
			return nil, err
		}
		codes[strings.ToUpper(string(name))] = true
		at += body + int64(size)
	}
}

type countingByteReader struct {
	r io.ByteReader
	n int64
}

func (c *countingByteReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

// withoutMissingGeo leaves out of xray's rules the categories that are not in
// its databases, and a rule that has nothing left to match on; the log names
// them.
func (s *Session) withoutMissingGeo(rules []interface{}) []interface{} {
	out := make([]interface{}, 0, len(rules))
	var missing []string
	for _, r := range rules {
		m, _ := r.(map[string]interface{})
		empty := false
		for _, field := range []string{"domain", "ip"} {
			vals, _ := m[field].([]string)
			left, gone := s.splitMissingGeo(vals)
			if len(gone) == 0 {
				continue
			}
			missing = append(missing, gone...)
			m[field] = left
			empty = empty || len(left) == 0
		}
		if !empty {
			out = append(out, r)
		}
	}
	if len(missing) > 0 {
		Logf("warning", "routing: not in xray's databases, left out: %s", strings.Join(uniqueStrings(missing), ", "))
	}
	return out
}

func (s *Session) splitMissingGeo(vals []string) (left, gone []string) {
	for _, v := range vals {
		if geoMissing(s.RuleSetDir, v) {
			gone = append(gone, v)
		} else {
			left = append(left, v)
		}
	}
	return left, gone
}
