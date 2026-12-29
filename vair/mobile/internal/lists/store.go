package lists

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"vair/internal/osutil"
	"vair/internal/subscription"
)

// On the disk: lists.json has the lists, the choice and the order the servers are
// shown in, and each list's servers are in a file of their own, so that a tap on a
// server does not write all of them again. The links are secrets: the folder is the
// app's own, and no backup takes it.

type index struct {
	Lists  []*kept `json:"lists"`
	Chosen Choice  `json:"chosen,omitzero"`
	Order  string  `json:"order,omitempty"`
}

// kept is a list in the file. Before 0.10 a list had one source, and what is now of
// the source stood beside the rest of it.
type kept struct {
	List
	Old
}

// Old is the only source of a list as it was kept before 0.10, and carried to
// another phone.
type Old struct {
	Address string            `json:"address,omitempty"`
	About   subscription.Meta `json:"about,omitzero"`
	Updated time.Time         `json:"updated,omitzero"`
}

// sources are the ones of a list, whenever it was written.
func (o Old) sources(now []Source) []Source {
	if len(now) > 0 || o.Address == "" {
		return now
	}
	return []Source{{ID: 1, Address: o.Address, About: o.About, Updated: o.Updated}}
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
	for _, k := range x.Lists {
		k.List.Sources = k.sources(k.List.Sources)
		l.lists = append(l.lists, &k.List)
	}
	l.chosen, l.order = x.Chosen, x.Order
	if l.find(Own) == nil {
		l.lists = append([]*List{{ID: Own}}, l.lists...)
	}
	for _, y := range l.lists {
		var servers []Server
		problems = errors.Join(problems, load(l.serversFile(y.ID), &servers))
		for _, k := range servers {
			s := Read(k.Link)
			s.Known, s.From = k.Known, k.From
			if s.From == nil && len(y.Sources) > 0 {
				s.From = []int{y.Sources[0].ID}
			}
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
	x := index{Chosen: l.chosen, Order: l.order}
	for _, y := range l.lists {
		x.Lists = append(x.Lists, &kept{List: *y})
	}
	return write(filepath.Join(l.dir, indexFile), x)
}

func (l *Lists) saveServers(x *List) error { return write(l.serversFile(x.ID), x.servers) }

func (l *Lists) removeServers(id string) error {
	if err := os.Remove(l.serversFile(id)); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
