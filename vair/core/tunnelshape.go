package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"vair/helper/api"
	"vair/internal/enginecfg"
	"vair/internal/link"
	"vair/internal/osutil"
	"vair/internal/tunclient"
)

// tunnelShape is what a tunnel that is up was made as: enough to tell
// whether another server would get the same one, and to have it lead there.
type tunnelShape struct {
	iface   string
	port    int                // of the forwarder in front of the server's engine
	session *enginecfg.Session // the configuration was built from
	key     string             // tunnelKey of it
	dns     string             // the server its own questions for names go to

	// put replaces one of the files that name the server (enginecfg.ServerFiles),
	// allow tells the block whom the engines dial; nil where it need not know.
	put   func(name string, data []byte) error
	allow func(servers []string) error

	mu   sync.Mutex
	last map[string]string // the files as they are
	over bool
}

// errServerFiles is a tunnel that has to do without them.
var errServerFiles = errors.New("the files that name the server could not be handed over")

// newTunnelShape writes the files for the first server and has session name them.
func newTunnelShape(session *enginecfg.Session, iface string, port int, nodes []*link.Node) *tunnelShape {
	dir := osutil.VolatileDir()
	t := &tunnelShape{
		iface: iface, port: port, session: session, last: map[string]string{},
		put: func(name string, data []byte) error { return os.WriteFile(filepath.Join(dir, name), data, 0o600) },
	}
	if err := t.write(enginecfg.ServerFiles(nodes[0].Dials(), nodes)); err != nil {
		vlog("warning", "tunnel: %v: %v", errServerFiles, err)
		t.dropFiles()
		return nil
	}
	session.ServerFiles = dir
	return t
}

// builtAs remembers the configuration the tunnel starts with, before anything in
// it is changed on the way to the engine.
func (t *tunnelShape) builtAs(cfg map[string]interface{}) {
	t.key, t.dns = tunnelKey(cfg), enginecfg.RemoteDNSHost(cfg)
}

// runsInHelper has the files go to the helper from now on: it has copies of its
// own, and the ones here have the server's address in them.
func (t *tunnelShape) runsInHelper(h *tunclient.Client) {
	t.dropFiles()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.over = false
	t.put = func(name string, data []byte) error {
		_, err := h.PutRuleSet(name, data)
		return err
	}
	t.allow = func(servers []string) error { return h.AllowServers(servers, allowLANTraffic(), helperIPv6Around()) }
}

// lead has the tunnel serve every server s uses, and the one it is about to try.
func (t *tunnelShape) lead(s *legSwitch) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.over {
		return nil
	}
	// Asked under the lock: two callers at once must not leave the older list.
	servers, nodes := s.inUse()
	if len(servers) > api.MaxServerIPs {
		// The block takes no more, and one of those left out could be in use.
		return fmt.Errorf("%d servers at once", len(servers))
	}
	if t.allow != nil {
		if err := t.allow(servers); err != nil {
			return err
		}
	}
	return t.write(enginecfg.ServerFiles(servers, nodes))
}

func (t *tunnelShape) write(files map[string][]byte) error {
	for name, data := range files {
		if t.last[name] == string(data) {
			continue
		}
		if err := t.put(name, data); err != nil {
			return err
		}
		t.last[name] = string(data)
	}
	return nil
}

// dropFiles removes them; they have the servers' addresses in them.
func (t *tunnelShape) dropFiles() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.over = true
	for _, name := range enginecfg.ServerFileNames() {
		os.Remove(filepath.Join(osutil.VolatileDir(), name)) //nolint:errcheck
	}
}

// fits builds the configuration this tunnel would have for nodes and reports
// whether it is the one it has. session is what a new engine is built from, with
// the settings as they are now.
func (t *tunnelShape) fits(nodes []*link.Node) (session *enginecfg.Session, ok bool) {
	session = tunSession()
	session.FakeIPPart, session.DirectUDP, session.ServerFiles = t.session.FakeIPPart, t.session.DirectUDP, t.session.ServerFiles
	return session, tunnelKey(hybridTUNConfig(session, nodes, t.iface, t.port)) == t.key
}

// tunnelKey is the same for two configurations that make the same tunnel: what
// they say, and the state of the lists they name.
func tunnelKey(cfg map[string]interface{}) string {
	data, err := json.Marshal(cfg)
	if err != nil {
		return ""
	}
	var key strings.Builder
	key.Write(data)
	route, _ := cfg["route"].(map[string]interface{})
	sets, _ := route["rule_set"].([]interface{})
	for _, raw := range sets {
		set, _ := raw.(map[string]interface{})
		path, _ := set["path"].(string)
		if path == "" || slices.Contains(enginecfg.ServerFileNames(), filepath.Base(path)) {
			continue
		}
		if st, err := os.Stat(path); err == nil {
			fmt.Fprintf(&key, "\n%s %d %d", path, st.Size(), st.ModTime().UnixNano())
		}
	}
	return key.String()
}
