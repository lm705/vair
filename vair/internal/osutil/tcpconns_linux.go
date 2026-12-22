package osutil

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// TCPConns are the machine's TCP connections over IPv4 and IPv6, listening
// sockets left out: those are not a conversation. The kernel lists them in
// /proc/net/tcp and /proc/net/tcp6, each with the inode of its socket, and the
// program is the process that has that inode among its open files.
func TCPConns() []TCPConn {
	conns := append(readProcNetTCP("/proc/net/tcp"), readProcNetTCP("/proc/net/tcp6")...)
	if len(conns) == 0 {
		return nil
	}
	owners := socketOwners()
	out := make([]TCPConn, len(conns))
	for i, c := range conns {
		out[i] = TCPConn{Remote: c.remote, Port: c.port, State: c.state, Program: owners[c.inode]}
	}
	return out
}

// procTCPState maps the hex state in /proc/net/tcp to the two words worth
// showing. The numbers are the kernel's TCP_* enum, not the MIB one Windows
// uses, so the mapping is written out rather than shared.
func procTCPState(hexState string) (name string, listening bool) {
	switch strings.ToUpper(hexState) {
	case "01":
		return "established", false
	case "0A":
		return "listening", true
	case "02", "03":
		return "connecting", false
	case "04", "05", "06", "07", "08", "09", "0B":
		return "closing", false
	}
	return "", false
}

// procAddr parses the "0100007F:1F90" half of a /proc/net/tcp line.
//
// The address is the raw bytes of the socket structure printed as hex, so it is
// little-endian per 32-bit word: 0100007F is 127.0.0.1, and an IPv6 address is
// four such words. The port is big-endian, because that is how it sits in the
// structure. Getting either backwards produces plausible-looking nonsense
// rather than an error, which is why this is one function with one test.
func procAddr(field string) (net.IP, int) {
	parts := strings.Split(field, ":")
	if len(parts) != 2 {
		return nil, 0
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return nil, 0
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		w := binary.BigEndian.Uint32(raw[i : i+4])
		binary.LittleEndian.PutUint32(raw[i:i+4], w)
	}
	port, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return nil, 0
	}
	return net.IP(raw), int(port)
}

// procConn is one line of /proc/net/tcp{,6} reduced to what the panel wants.
type procConn struct {
	remote net.IP
	port   int
	state  string
	inode  string
}

// readProcNetTCP parses one of the kernel's socket tables.
func readProcNetTCP(path string) []procConn {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []procConn
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 { // header
			continue
		}
		f := strings.Fields(line)
		// sl local rem st tx:rx retr uid timeout inode
		if len(f) < 10 {
			continue
		}
		state, listening := procTCPState(f[3])
		if listening || state == "" {
			continue
		}
		ip, port := procAddr(f[2])
		if ip == nil {
			continue
		}
		out = append(out, procConn{remote: ip, port: port, state: state, inode: f[9]})
	}
	return out
}

// socketOwners maps socket inode → program name by walking /proc/<pid>/fd.
//
// One pass over every process we are allowed to look at, building the whole map
// at once: the alternative is a walk per connection, and a busy machine has
// hundreds. Unreadable processes are skipped in silence — that is the "another
// user's program shows no name" limit, and it is not an error to report.
func socketOwners() map[string]string {
	owners := map[string]string{}
	pids, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	for _, p := range pids {
		if !p.IsDir() {
			continue
		}
		pid := p.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", pid, "fd"))
		if err != nil {
			continue // not ours to read
		}
		name := ""
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join("/proc", pid, "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			if name == "" {
				name = readComm(pid)
			}
			owners[inode] = name
		}
	}
	return owners
}
