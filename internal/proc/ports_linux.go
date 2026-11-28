package proc

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func listening() (map[uint64]Listener, bool) {
	out := map[uint64]Listener{}
	ok := false
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		file, err := os.Open(f)
		if err != nil {
			continue
		}
		ok = true
		sc := bufio.NewScanner(file)
		sc.Scan() // the heading
		for sc.Scan() {
			// sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
			fs := strings.Fields(sc.Text())
			if len(fs) < 10 || fs[3] != "0A" { // TCP_LISTEN
				continue
			}
			host, port, found := strings.Cut(fs[1], ":")
			if !found {
				continue
			}
			addr, err := kernelAddr(host)
			p, err2 := strconv.ParseUint(port, 16, 16)
			inode, err3 := strconv.ParseUint(fs[9], 10, 64)
			if err != nil || err2 != nil || err3 != nil || inode == 0 {
				continue
			}
			out[inode] = Listener{Address: addr.Unmap().String(), Port: int(p), Inode: inode}
		}
		file.Close()
	}
	return out, ok
}

// kernelAddr reads /proc/net/tcp's address: 32-bit words in hex, each in
// the machine's (little-endian) byte order.
func kernelAddr(h string) (netip.Addr, error) {
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.Addr{}, os.ErrInvalid
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, _ := netip.AddrFromSlice(b)
	return a, nil
}

func sockets(pid int) ([]uint64, bool) {
	dir := path(pid, "fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	var out []uint64
	for _, e := range ents {
		l, err := os.Readlink(dir + "/" + e.Name())
		if err != nil {
			continue
		}
		if s, ok := strings.CutPrefix(l, "socket:["); ok {
			if n, err := strconv.ParseUint(strings.TrimSuffix(s, "]"), 10, 64); err == nil {
				out = append(out, n)
			}
		}
	}
	return out, true
}

func parents() map[int]int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	out := map[int]int{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if pp := parent(pid); pp > 0 {
			out[pid] = pp
		}
	}
	return out
}

func startTime(pid int) uint64 {
	raw, err := os.ReadFile(path(pid, "stat"))
	if err != nil {
		return 0
	}
	// After "(comm)", which may hold spaces: state is field 3, starttime 22.
	s := string(raw)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0
	}
	fs := strings.Fields(s[i+1:])
	if len(fs) < 20 {
		return 0
	}
	n, _ := strconv.ParseUint(fs[19], 10, 64)
	return n
}
