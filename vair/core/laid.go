package core

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Tunnels laid ahead of the programs that will want them.
//
// When a server picked by hand has answered, the connections open on the one before
// are cut, and their programs make them again at once, to the same sites. A new
// connection takes four round trips to its first answer: two to the server, two to
// the site through it. The first two are done while the server is being checked: the
// requests that made the open connections are made to it again, and the program that
// comes back with one of them finds the way open.
//
// Nothing is said to the site on them, and those nobody comes for are closed.

const (
	// More than a browser with a few pages open is in the middle of.
	laidMost = 24
	// For one site.
	laidEach = 2
	// So long after the change nobody comes back for an old connection.
	laidLast = 5 * time.Second
	// A connection silent for longer may not be missed by its program, and the site
	// need not hear from the new server for nothing.
	laidLately = 30 * time.Second
)

// tunnelRequest is what a program said to the proxy for a TLS connection.
type tunnelRequest struct {
	dest  string
	head  []byte
	login int    // of head: what comes before the request of a SOCKS client
	reply []byte // what the proxy has answered
}

// laidTunnels are the ones of a leg, by the request they answer.
type laidTunnels struct {
	mu   sync.Mutex
	free map[string][]*laidTunnel
	over bool
}

type laidTunnel struct {
	conn  net.Conn
	reply []byte        // the proxy's, to all of the request
	seen  chan struct{} // closed when watch has ended
	alive bool          // what it has seen
}

// lay has tunnels laid through to, for the connections open on from.
func (s *legSwitch) lay(from, to *leg) {
	type wanted struct {
		*tunnelRequest
		port int
		last int64
	}
	var all []wanted
	s.mu.Lock()
	for r := range from.relays {
		req, o := r.tls.Load(), r.opening.Load()
		if req == nil || o == nil || !to.laysTo(req.dest) || int64(sinceStart())-r.last.Load() > int64(laidLately) {
			continue
		}
		w := wanted{tunnelRequest: req, port: o.port(to), last: r.last.Load()}
		if s.tunnel != nil && r.goesTo(s.tunnel.dns) {
			w.last = int64(sinceStart()) + 1 // the names of all the others wait for it
		}
		all = append(all, w)
	}
	s.mu.Unlock()
	slices.SortFunc(all, func(a, b wanted) int { return int(min(max(b.last-a.last, -1), 1)) })
	each, laid := map[string]int{}, 0
	for _, w := range all {
		key := string(w.head)
		if each[key] == laidEach || laid == laidMost {
			continue
		}
		each[key]++
		laid++
		go func() {
			if conn, reply, err := to.tunnel(w.port, w.tunnelRequest); err == nil {
				to.laid.add(key, conn, reply)
			}
		}()
	}
	time.AfterFunc(laidLast, to.laid.close)
}

// tunnel makes req through l again. port is the one for such a request.
func (l *leg) tunnel(port int, req *tunnelRequest) (conn net.Conn, reply []byte, err error) {
	if l.laidPort == 0 || len(req.reply) == 0 {
		return askEngine(port, req.head, req.login)
	}
	login := base64.StdEncoding.EncodeToString([]byte(l.laidLogin.User + ":" + l.laidLogin.Pass))
	conn, _, err = askEngine(l.laidPort, fmt.Appendf(nil,
		"CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\nProxy-Authorization: Basic %s\r\n\r\n", req.dest, login), 0)
	return conn, req.reply, err
}

// takesTunnels finds out what the engine with the configuration cfg makes of the
// first words of a connection. An xray that looks for a name in them waits for them,
// 200 ms, before it goes anywhere, so it gets a listener that does not look, with the
// same routing: a tunnel to a name needs no other.
func (l *leg) takesTunnels(engine string, cfg map[string]interface{}) {
	l.sniffs = sniffingOf(cfg)
	if engine != "xray" || l.sniffs != sniffsNames {
		return
	}
	port, err := findFreePort()
	if err != nil {
		return
	}
	l.laidPort, l.laidLogin = port, newSrcFetchLogin()
	inbounds, _ := cfg["inbounds"].([]interface{})
	cfg["inbounds"] = append(inbounds, map[string]interface{}{
		"tag": "laid", "listen": "127.0.0.1", "port": port, "protocol": "http",
		"settings": map[string]interface{}{
			"accounts": []interface{}{map[string]interface{}{"user": l.laidLogin.User, "pass": l.laidLogin.Pass}},
		},
	})
}

// laysTo reports whether its engine would take a connection to dest where it goes
// before a word has been said on it. One that looks for the site's name in the first
// words may go by that name, and an address alone would lead elsewhere.
func (l *leg) laysTo(dest string) bool {
	switch l.sniffs {
	case sniffsNot:
		return true
	case sniffsNames:
		host, _, err := net.SplitHostPort(dest)
		return err == nil && net.ParseIP(host) == nil
	}
	return false
}

// What an engine makes of the first words of a connection.
type sniffing int

const (
	sniffsForRules sniffing = iota // the way it goes may depend on them
	sniffsNames
	sniffsNot
)

// sniffingOf is that of the engine with the configuration cfg.
func sniffingOf(cfg map[string]interface{}) sniffing {
	inbounds, _ := cfg["inbounds"].([]interface{})
	names := slices.ContainsFunc(inbounds, func(raw interface{}) bool {
		in, _ := raw.(map[string]interface{})
		return in["sniffing"] != nil
	})
	for _, part := range []string{"routing", "route"} { // xray's, sing-box's
		routing, _ := cfg[part].(map[string]interface{})
		rules, _ := routing["rules"].([]interface{})
		if slices.ContainsFunc(rules, asksForProtocol) {
			return sniffsForRules
		}
		names = names || slices.ContainsFunc(rules, func(raw interface{}) bool {
			rule, _ := raw.(map[string]interface{})
			return rule["action"] == "sniff"
		})
	}
	if names {
		return sniffsNames
	}
	return sniffsNot
}

// asksForProtocol reports whether a rule is about what a connection speaks, which a
// TLS one could match.
func asksForProtocol(raw interface{}) bool {
	rule, _ := raw.(map[string]interface{})
	if protocol := rule["protocol"]; protocol != nil && protocol != "dns" {
		if s := strings.Trim(fmt.Sprint(protocol), "[]"); s != "bittorrent" {
			return true
		}
	}
	parts, _ := rule["rules"].([]interface{})
	return slices.ContainsFunc(parts, asksForProtocol)
}

func (t *laidTunnels) add(key string, conn net.Conn, reply []byte) {
	tunnel := &laidTunnel{conn: conn, reply: reply, seen: make(chan struct{})}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.over {
		conn.Close()
		return
	}
	if t.free == nil {
		t.free = map[string][]*laidTunnel{}
	}
	t.free[key] = append(t.free[key], tunnel)
	go tunnel.watch()
}

// watch waits for the end of a tunnel that nobody uses. The site has nothing to say
// on it: whatever comes is one.
func (t *laidTunnel) watch() {
	defer close(t.seen)
	n, err := t.conn.Read(make([]byte, 1))
	t.alive = n == 0 && errors.Is(err, os.ErrDeadlineExceeded)
}

// take is a tunnel for a program that has made this request; nil without one.
func (t *laidTunnels) take(head []byte) *laidTunnel {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := string(head)
	for len(t.free[key]) > 0 {
		tunnel := t.free[key][0]
		t.free[key] = t.free[key][1:]
		tunnel.conn.SetReadDeadline(time.Now()) //nolint:errcheck // watch has its answer then
		<-tunnel.seen
		if tunnel.alive {
			tunnel.conn.SetReadDeadline(time.Time{}) //nolint:errcheck
			return tunnel
		}
		tunnel.conn.Close()
	}
	return nil
}

func (t *laidTunnels) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.over = true
	for _, tunnels := range t.free {
		for _, tunnel := range tunnels {
			tunnel.conn.Close()
		}
	}
	t.free = nil
}

// useLaid has it go on over a tunnel that has been laid for its request; t is nil
// when there is none. mu is held.
func (o *opening) useLaid(t *laidTunnel) {
	if t == nil {
		return
	}
	o.Conn.Close()
	o.Conn, o.laid = t.conn, true
	o.ahead = t.reply[min(len(o.reply), len(t.reply)):]
}

// noteTLS keeps the request of a connection that is a TLS one. mu is held.
func (o *opening) noteTLS() {
	if o.head == 0 {
		return
	}
	req := &tunnelRequest{dest: o.dest, head: bytes.Clone(o.said[:o.head]), login: o.login}
	if o.replied {
		req.reply = bytes.Clone(o.reply)
	}
	o.r.tls.Store(req)
}
