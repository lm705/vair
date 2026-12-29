package link

import (
	"cmp"
	"encoding/json"
	"strings"
)

// XHTTPDownload is the second server of an xhttp configuration: the download
// half of its connections may have an address of its own
// (extra.downloadSettings), which the engine dials beside the server's.
type XHTTPDownload struct {
	settings map[string]interface{} // xray's downloadSettings
	save     func()                 // puts them back where they were read
}

// XHTTPDownload is the node's, nil without one.
func (n *Node) XHTTPDownload() *XHTTPDownload {
	if n == nil {
		return nil
	}
	if n.JSON != nil {
		if n.JSON.Engine != "xray" {
			return nil
		}
		xhttp := foldedMap(n.JSON.Outbound, "streamSettings")
		if m := foldedMap(xhttp, "xhttpSettings"); m != nil {
			xhttp = m
		} else {
			xhttp = foldedMap(xhttp, "splithttpSettings")
		}
		// With an "extra" xray reads the rest from there.
		if m := foldedMap(xhttp, "extra"); m != nil {
			xhttp = m
		}
		if d := foldedMap(xhttp, "downloadSettings"); d != nil {
			return &XHTTPDownload{settings: d, save: func() {}} // the outbound's own map
		}
		return nil
	}
	sp := n.Stream()
	if sp == nil || sp.TransportName() != "xhttp" {
		return nil
	}
	extra := JSONObject(sp.Extra)
	if d := foldedMap(extra, "downloadSettings"); d != nil {
		return &XHTTPDownload{settings: d, save: func() {
			if data, err := json.Marshal(extra); err == nil {
				sp.Extra = string(data)
			}
		}}
	}
	return nil
}

// Dials are the addresses a connection to the node's server goes to: the
// server's, and that of its download half when it has one.
func (n *Node) Dials() []string {
	out := []string{n.Host}
	if a := n.XHTTPDownload().Address(); a != "" && a != n.Host {
		out = append(out, a)
	}
	return out
}

// Address is the server the download half dials; "" when none is named.
func (d *XHTTPDownload) Address() string {
	if d == nil {
		return ""
	}
	return JSONStr(d.settings[foldedKey(d.settings, "address")])
}

// Port is the port it dials.
func (d *XHTTPDownload) Port() int {
	if d == nil {
		return 0
	}
	return jsonInt(d.settings[foldedKey(d.settings, "port")])
}

// Handshake is what the download half opens with: its transport and TLS are its
// own, not the server's.
func (d *XHTTPDownload) Handshake() Handshake {
	if d == nil {
		return Handshake{}
	}
	security := strings.ToLower(JSONStr(d.settings[foldedKey(d.settings, "security")]))
	tls := foldedMap(d.settings, security+"Settings")
	h := Handshake{Kind: streamHandshake(
		StreamNetwork(cmp.Or(JSONStr(d.settings[foldedKey(d.settings, "method")]), JSONStr(d.settings[foldedKey(d.settings, "network")]))), security,
		jsonStrings(tls[foldedKey(tls, "alpn")]), foldedMap(d.settings, "finalmask"))}
	if h.Kind == TLSHandshake {
		h.SNI = JSONStr(tls[foldedKey(tls, "serverName")])
	}
	return h
}

// SetAddress puts ip in the address's place, and keeps the name where the
// engine would take it from the address: the TLS name, or the Host header of a
// download without TLS.
func (d *XHTTPDownload) SetAddress(ip string) {
	name := d.Address()
	d.settings[foldedKey(d.settings, "address")] = ip
	in, key := "xhttpSettings", "host"
	switch strings.ToLower(JSONStr(d.settings[foldedKey(d.settings, "security")])) {
	case "tls":
		in, key = "tlsSettings", "serverName"
	case "reality":
		in, key = "realitySettings", "serverName"
	}
	m := ensureMap(d.settings, foldedKey(d.settings, in))
	if key = foldedKey(m, key); JSONStr(m[key]) == "" {
		m[key] = name
	}
	d.save()
}

// EachECH passes every ech= value xray gets with the node through f and keeps
// what it returns.
func (n *Node) EachECH(f func(string) string) {
	if n == nil {
		return
	}
	inTLS := func(stream map[string]interface{}) (changed bool) {
		tls := foldedMap(stream, "tlsSettings")
		key := foldedKey(tls, "echConfigList")
		if v := JSONStr(tls[key]); v != "" && f(v) != v {
			tls[key] = f(v)
			return true
		}
		return false
	}
	if sp := n.Stream(); sp != nil && sp.ECH != "" {
		sp.ECH = f(sp.ECH)
	}
	if n.JSON != nil && n.JSON.Engine == "xray" {
		inTLS(foldedMap(n.JSON.Outbound, "streamSettings"))
	}
	if d := n.XHTTPDownload(); d != nil && inTLS(d.settings) {
		d.save()
	}
}

// ECHLookedUp reports whether a sing-box outbound asks for ECH and leaves its
// keys for sing-box to find in DNS.
func ECHLookedUp(p *JSONParams) bool {
	ech := jsonMap(jsonMap(p.Outbound, "tls"), "ech")
	return JSONBool(ech["enabled"]) && ech["config"] == nil && JSONStr(ech["config_path"]) == ""
}

// foldedKey is key as m spells it: xray reads its JSON whatever the case.
func foldedKey(m map[string]interface{}, key string) string {
	if _, ok := m[key]; ok {
		return key
	}
	for k := range m {
		if strings.EqualFold(k, key) {
			return k
		}
	}
	return key
}

func foldedMap(m map[string]interface{}, key string) map[string]interface{} {
	return jsonMap(m, foldedKey(m, key))
}
