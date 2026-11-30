package proc

import (
	"net"
	"os"
	"slices"
	"testing"
)

// Listening finds this process's own listeners, IPv4 and IPv6, and Sockets
// names them among its descriptors.
func TestListening(t *testing.T) {
	var want []Listener
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Logf("%s: %v", addr, err) // no IPv6 here
			continue
		}
		defer l.Close()
		a := l.Addr().(*net.TCPAddr)
		want = append(want, Listener{Address: a.IP.String(), Port: a.Port})
	}
	all, ok := Listening()
	if !ok {
		t.Fatal("no /proc/net/tcp")
	}
	mine, ok := Sockets(os.Getpid())
	if !ok {
		t.Fatal("can't read our own descriptors")
	}
	for _, w := range want {
		found := false
		for ino, l := range all {
			if l.Address == w.Address && l.Port == w.Port {
				found = slices.Contains(mine, ino)
			}
		}
		if !found {
			t.Errorf("%s:%d isn't listed as ours", w.Address, w.Port)
		}
	}
	if Parents()[os.Getpid()] != os.Getppid() {
		t.Error("Parents doesn't know our parent")
	}
	if StartTime(os.Getpid()) == 0 {
		t.Error("no start time")
	}
}

func TestKernelAddr(t *testing.T) {
	for h, want := range map[string]string{
		"0100007F":                         "127.0.0.1",
		"00000000":                         "0.0.0.0",
		"00000000000000000000000001000000": "::1",
		"0000000000000000FFFF00000100007F": "::ffff:127.0.0.1", // unmapped by the caller
	} {
		a, err := kernelAddr(h)
		if err != nil || a.String() != want {
			t.Errorf("%s: %v %v, want %s", h, a, err, want)
		}
	}
}
