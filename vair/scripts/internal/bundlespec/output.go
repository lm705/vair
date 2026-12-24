package bundlespec

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"vair/helper/zapret"
)

// Output is what a port tool is about to put into the bundle source. The tool
// adds each file as it has read and checked it, and Write changes the folder
// only at the end: a checkout that turns out to be the wrong folder leaves the
// bundle as it was.
type Output struct {
	dir   string
	own   []string
	files map[string][]byte
}

// NewOutput prepares files for dir, the bundle source. own are the folders the
// tool fills by itself ("presets/flowseal"): Write empties them first, so what
// a new run no longer has does not stay behind.
func NewOutput(dir string, own ...string) *Output {
	return &Output{dir: dir, own: own, files: map[string][]byte{}}
}

// Add takes one file under its path in the bundle, which has to be one the
// service would open. The same path with other contents is an error.
func (o *Output) Add(rel string, data []byte) error {
	clean, err := zapret.BundleRel(rel)
	if err != nil {
		return err
	}
	if have, ok := o.files[clean]; ok && !bytes.Equal(have, data) {
		return fmt.Errorf("two different files want to be %s", clean)
	}
	o.files[clean] = data
	return nil
}

// Write puts the files in place and then bundle.json, which names them.
func (o *Output) Write(s *Spec) error {
	for _, d := range o.own {
		if err := os.RemoveAll(filepath.Join(o.dir, filepath.FromSlash(d))); err != nil {
			return err
		}
	}
	for rel, data := range o.files {
		p := filepath.Join(o.dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return err
		}
	}
	return Write(filepath.Join(o.dir, "bundle.json"), s)
}

// Text is a text file's contents the way git keeps everything under bundle/src:
// with LF. A CRLF copy would be hashed into the manifest as it is here and as
// LF after a fresh checkout.
func Text(data []byte) []byte { return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")) }

// maxFake bounds a fake payload: it is sent as one packet or a few.
const maxFake = 4096

// ReadFake reads a fake payload out of dir. name comes from somebody else's
// strategy, so it has to be a plain file name: anything else could read a file
// from outside the checkout into the bundle.
func ReadFake(dir, name string) ([]byte, error) {
	if !strings.HasSuffix(name, ".bin") || strings.ContainsAny(name, `/\:`) || strings.HasPrefix(name, ".") {
		return nil, fmt.Errorf("%q is not a fake payload's file name", name)
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > maxFake {
		return nil, fmt.Errorf("%s: %d bytes is not a fake payload", name, len(data))
	}
	return data, nil
}
