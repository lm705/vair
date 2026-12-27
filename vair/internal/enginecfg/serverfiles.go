package enginecfg

import (
	"encoding/json"
	"path/filepath"

	"vair/internal/link"
)

// What a tunnel in front of an xray knows about the server, in files.
//
// HybridTUN sends what goes to the server around the tunnel by its address, and
// refuses QUIC where the server does not carry it. In the configuration that
// holds for as long as the engine runs, and another server took another tunnel:
// a new adapter and new routes, and with the old ones went every open connection
// on the computer. sing-box reads a rule-set file again as soon as it changes,
// so both are there.
const (
	serversTag = "vpn-servers"
	noQUICTag  = "vpn-no-quic"
)

// ServerFiles are the files of Session.ServerFiles by name: for servers at
// addrs, new connections going out through nodes.
func ServerFiles(addrs []string, nodes []*link.Node) map[string][]byte {
	file := func(tag string, on bool, rule map[string]interface{}) (string, []byte) {
		rules := []interface{}{}
		if on {
			rules = append(rules, rule)
		}
		data, _ := json.Marshal(map[string]interface{}{"version": 3, "rules": rules})
		return serverFileName(tag), data
	}
	files := map[string][]byte{}
	pins := hostPrefixes(addrs...)
	name, data := file(serversTag, len(pins) > 0, map[string]interface{}{"ip_cidr": pins})
	files[name] = data
	name, data = file(noQUICTag, refusesQUIC(nodes), map[string]interface{}{"network": "udp", "port": 443})
	files[name] = data
	return files
}

func serverFileName(tag string) string { return tag + ".srs" }

// ServerFileNames are the names of the files.
func ServerFileNames() []string {
	return []string{serverFileName(serversTag), serverFileName(noQUICTag)}
}

// addServerFiles declares them, ahead of the other sets: a helper takes only so
// many, and a tunnel can do without a country's list but not without these.
func addServerFiles(cfg map[string]interface{}, dir string) {
	route := cfg["route"].(map[string]interface{})
	var sets []interface{}
	for _, tag := range []string{serversTag, noQUICTag} {
		sets = append(sets, map[string]interface{}{
			"type": "local", "tag": tag, "format": "source", "path": filepath.Join(dir, serverFileName(tag)),
		})
	}
	others, _ := route["rule_set"].([]interface{})
	route["rule_set"] = append(sets, others...)
}

// HasServerFiles reports whether cfg still declares both: a rule that names a
// set the engine does not have keeps it from starting.
func HasServerFiles(cfg map[string]interface{}) bool {
	route, _ := cfg["route"].(map[string]interface{})
	sets, _ := route["rule_set"].([]interface{})
	have := 0
	for _, raw := range sets {
		if set, _ := raw.(map[string]interface{}); set["tag"] == serversTag || set["tag"] == noQUICTag {
			have++
		}
	}
	return have == 2
}

// RemoteDNSHost is the server cfg asks through the tunnel, "" when there is none.
func RemoteDNSHost(cfg map[string]interface{}) string {
	dns, _ := cfg["dns"].(map[string]interface{})
	servers, _ := dns["servers"].([]interface{})
	for _, raw := range servers {
		if m, _ := raw.(map[string]interface{}); m["tag"] == "dns-remote" {
			host, _ := m["server"].(string)
			return host
		}
	}
	return ""
}
