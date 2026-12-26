package lists

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"vair/internal/osutil"
)

// On the disk: lists.json has the lists, the choice and the order the servers are
// shown in, and each list's servers are in a file of their own, so that a tap on a
// server does not write all of them again. The links are secrets: the folder is the
// app's own, and no backup takes it.

type index struct {
	Lists  []*List `json:"lists"`
	Chosen Choice  `json:"chosen,omitzero"`
	Order  string  `json:"order,omitempty"`
}

const indexFile = "lists.json"

func (l *Lists) serversFile(id string) string {
	return filepath.Join(l.dir, "servers-"+id+".json")
}

// Open reads the lists kept in a folder, which it makes when it is not there. A
// file that cannot be read is put aside and said in the error; what the others
// have is there all the same.
func Open(dir string) (*Lists, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &Lists{dir: dir}
	var x index
	problems := load(filepath.Join(dir, indexFile), &x)
	l.lists, l.chosen, l.order = x.Lists, x.Chosen, x.Order
	if l.find(Own) == nil {
		l.lists = append([]*List{{ID: Own}}, l.lists...)
	}
	for _, y := range l.lists {
		var kept []Server
		problems = errors.Join(problems, load(l.serversFile(y.ID), &kept))
		for _, k := range kept {
			s := Read(k.Link)
			s.Known = k.Known
			y.servers = append(y.servers, s)
		}
	}
	return l, problems
}

func load(path string, into any) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		if err = json.Unmarshal(data, into); err == nil {
			return nil
		}
		_ = os.Rename(path, path+".broken")
	}
	return fmt.Errorf("%s: %w", filepath.Base(path), err)
}

func write(path string, what any) error {
	data, err := json.Marshal(what)
	if err != nil {
		return err
	}
	return osutil.WriteFileDurable(path, data, 0o600)
}

func (l *Lists) save() error {
	return write(filepath.Join(l.dir, indexFile), index{l.lists, l.chosen, l.order})
}

func (l *Lists) saveServers(x *List) error { return write(l.serversFile(x.ID), x.servers) }

func (l *Lists) removeServers(id string) error {
	if err := os.Remove(l.serversFile(id)); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
