package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"strings"
	"testing"

	"vair/internal/link"

	"vair/internal/enginecfg"
)

// e26SSHKeys makes an ed25519 key: the private key as PEM, and its public half
// as an OpenSSH host-key line.
func e26SSHKeys(t *testing.T) (privPEM, hostKey string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	var blob []byte
	for _, part := range [][]byte{[]byte("ssh-ed25519"), pub} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(part)))
		blob = append(blob, part...)
	}
	return privPEM, "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

// SSH runs as sing-box's "ssh" outbound: given as a sing-box JSON config, or
// as a Clash entry, which becomes one.
func TestSSHAsSingboxOutbound(t *testing.T) {
	privPEM, hostKey := e26SSHKeys(t)
	doc := "proxies:\n" +
		"  - {name: ssh-pw, type: ssh, server: 1.2.3.4, port: 22, username: u, password: p, host-key: [\"" + hostKey + "\"]}\n" +
		"  - name: ssh-key\n    type: ssh\n    server: 1.2.3.4\n    port: 2222\n    username: u\n    private-key: |\n" +
		"      " + strings.ReplaceAll(strings.TrimSpace(privPEM), "\n", "\n      ") + "\n" +
		"  - {name: ssh-path, type: ssh, server: 1.2.3.4, port: 22, username: u, private-key: /home/u/.ssh/id_ed25519}\n"
	links, ok := link.ClashConfigsInText(doc)
	if !ok || len(links) != 3 {
		t.Fatalf("clash: %d links, %v", len(links), ok)
	}
	nodes := map[string]*link.Node{}
	for _, l := range links {
		n := mustNode(t, l)
		nodes[n.Name] = n
		if n.Kind != link.KindJSON || n.JSON.Engine != "singbox" || n.JSON.Protocol != "ssh" || enginecfg.EngineForNode(n) != "singbox" {
			t.Errorf("%s: kind %s, %+v", n.Name, n.Kind, n.JSON)
		}
	}
	ob := nodes["ssh-pw"].JSON.Outbound
	if ob["user"] != "u" || ob["password"] != "p" || e26ToJSON(ob["host_key"]) != `["`+hostKey+`"]` || nodes["ssh-pw"].Port != 22 {
		t.Errorf("ssh-pw: %s", e26ToJSON(ob))
	}
	if k, _ := nodes["ssh-key"].JSON.Outbound["private_key"].(string); !strings.Contains(k, "BEGIN PRIVATE KEY") {
		t.Errorf("ssh-key: the key was not carried inline")
	}
	if nodes["ssh-path"].JSON.Outbound["private_key_path"] != "/home/u/.ssh/id_ed25519" {
		t.Errorf("ssh-path: %s", e26ToJSON(nodes["ssh-path"].JSON.Outbound))
	}

	_, singbox := e26Engines(t)
	if singbox == "" {
		t.Skip("sing-box not in bin/ (scripts/download-engines.*) and VAIR_TEST_SINGBOX unset")
	}
	for _, name := range []string{"ssh-pw", "ssh-key"} {
		if msg := e26Check(t, "singbox", singbox, buildSingboxTestConfig(nodes[name], 18888)); msg != "" {
			t.Errorf("%s: sing-box rejects the config: %s", name, msg)
		}
	}
}
