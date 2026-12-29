package osutil

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
)

// UDPHolders are the UDP sockets that have one of the ports, as they are at some
// moment after the call.
func UDPHolders(ports map[uint16]bool) (out []UDPHolder, err error) {
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		data, err := os.ReadFile(f)
		if err != nil && f == "/proc/net/udp" {
			return nil, err // the other is not there with IPv6 off
		}
		out = append(out, udpHoldersIn(data, ports)...)
	}
	return out, nil
}

// udpHoldersIn reads such a table:
//
//	sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
//	42: 0100007F:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 31415 2 0000000000000000 0
func udpHoldersIn(table []byte, ports map[uint16]bool) (out []UDPHolder) {
	for line := range bytes.Lines(table) {
		f := bytes.Fields(line)
		if len(f) < 10 {
			continue
		}
		addr, port, ok := bytes.Cut(f[1], []byte{':'})
		p, err := strconv.ParseUint(string(port), 16, 16)
		if !ok || err != nil || !ports[uint16(p)] {
			continue
		}
		ip, inode := procNetAddr(addr), uint64(0)
		if inode, err = strconv.ParseUint(string(f[9]), 10, 64); err != nil || !ip.IsValid() || ip.IsLoopback() {
			continue
		}
		out = append(out, UDPHolder{Local: netip.AddrPortFrom(ip, uint16(p)), ID: inode})
	}
	return out
}

// procNetAddr reads an address as the tables have it: words of four bytes, each in
// the machine's own order.
func procNetAddr(s []byte) netip.Addr {
	b := make([]byte, hex.DecodedLen(len(s)))
	if _, err := hex.Decode(b, s); err != nil || len(b)%4 != 0 {
		return netip.Addr{}
	}
	for i := 0; i < len(b); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(b[i:]))
	}
	ip, _ := netip.AddrFromSlice(b)
	return ip.Unmap()
}

// lastOwners are the processes whose sockets were asked about last: the next one is
// a socket of theirs more often than not, and going through all processes takes long.
var lastOwners struct {
	sync.Mutex
	pids []string
}

// Program is the file the socket's process runs, "" when the system does not say: it
// is another user's.
func (h UDPHolder) Program() string {
	want := "socket:[" + strconv.FormatUint(h.ID, 10) + "]"
	lastOwners.Lock()
	defer lastOwners.Unlock()
	for i, pid := range lastOwners.pids {
		if hasFile(pid, want) {
			lastOwners.pids[0], lastOwners.pids[i] = pid, lastOwners.pids[0]
			return exeOf(pid)
		}
	}
	procs, _ := os.ReadDir("/proc")
	for _, d := range procs {
		if pid := d.Name(); pid[0] >= '0' && pid[0] <= '9' && hasFile(pid, want) {
			lastOwners.pids = append([]string{pid}, lastOwners.pids[:min(len(lastOwners.pids), 7)]...)
			return exeOf(pid)
		}
	}
	return ""
}

func hasFile(pid, want string) bool {
	dir := "/proc/" + pid + "/fd/"
	fds, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, fd := range fds {
		if link, _ := os.Readlink(dir + fd.Name()); link == want {
			return true
		}
	}
	return false
}

func exeOf(pid string) string {
	path, _ := os.Readlink("/proc/" + pid + "/exe")
	return strings.TrimSuffix(path, " (deleted)")
}
