package client

import (
	"encoding/json"
	"slices"
	"time"

	"vair/mobile/internal/lists"
	"vair/mobile/internal/settings"
	"vair/mobile/internal/transfer"
)

// What the user has, in a file for another phone or for this one after the app was
// removed: no backup of Android's has it. The password seals it (internal/transfer).

// contents is what is in the file.
type contents struct {
	Made     time.Time         `json:"made"`
	Lists    []lists.Carried   `json:"lists"`
	Chosen   lists.Choice      `json:"chosen,omitzero"`
	Order    string            `json:"order,omitempty"`
	Settings settings.Settings `json:"settings"`
}

// Pack makes the file.
func (c *Client) Pack(password string) ([]byte, error) {
	all := contents{Made: time.Now().Truncate(time.Second), Order: c.lists.Order(), Settings: *c.set.Load()}
	all.Lists, all.Chosen = c.lists.Carry()
	what, err := json.Marshal(all)
	if err != nil {
		return nil, err
	}
	return transfer.Seal(what, password)
}

func unpack(file []byte, password string) (all contents, err error) {
	what, err := transfer.Open(file, password)
	if err == nil {
		err = json.Unmarshal(what, &all)
	}
	all.Settings = all.Settings.Brought()
	return all, err
}

// packedView is what the window shows of a file before anything is taken: another's
// settings may send past the VPN what goes through it here.
type packedView struct {
	Made             int64             `json:"made"`
	Servers          int               `json:"servers"` // of the user's own list
	NewServers       int               `json:"newServers"`
	Subscriptions    int               `json:"subscriptions"`
	NewSubscriptions int               `json:"newSubscriptions"`
	Settings         settings.Settings `json:"settings"`
}

// Unpack says what is in a file.
func (c *Client) Unpack(file []byte, password string) (string, error) {
	all, err := unpack(file, password)
	if err != nil {
		return "", err
	}
	v := packedView{Made: unix(all.Made), Settings: all.Settings}
	for _, l := range all.Lists {
		if l.ID == lists.Own {
			v.Servers = len(l.Servers)
		} else {
			v.Subscriptions++
		}
	}
	v.NewServers, v.NewSubscriptions = c.lists.News(all.Lists)
	return text(v), nil
}

// Take adds the lists of a file to those there are, and puts its settings in the
// place of the user's. A connection there is goes on by its own.
func (c *Client) Take(file []byte, password string, withLists, withSettings bool) error {
	all, err := unpack(file, password)
	if err != nil {
		return err
	}
	if withLists {
		if err := c.lists.Bring(all.Lists, all.Chosen); err != nil {
			return err
		}
		c.first()
	}
	if withSettings {
		here := c.lists.Same(all.Lists)
		var pool []string
		for _, id := range all.Settings.Auto.Lists {
			if id = here[id]; id != "" {
				pool = append(pool, id)
			}
		}
		all.Settings.Auto.Lists = pool
		if err := c.put(all.Settings); err != nil {
			return err
		}
		if slices.Contains(orders, all.Order) { // a newer Vair may have others
			if err := c.Sort(all.Order); err != nil {
				return err
			}
		}
	}
	c.tell()
	return nil
}
