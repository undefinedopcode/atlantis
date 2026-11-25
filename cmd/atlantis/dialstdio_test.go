package main

import (
	"bytes"
	"io"
	"net"
	"path/filepath"
	"testing"
)

func TestSocketPath(t *testing.T) {
	for in, want := range map[string]string{"unix:///run/x.sock": "/run/x.sock", "/run/y": "/run/y"} {
		if got, err := socketPath(in); err != nil || got != want {
			t.Fatalf("%s: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"https://host", "relative.sock", "unix://rel"} {
		if _, err := socketPath(bad); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
	if got, _ := socketPath(""); got != defaultSocket() {
		t.Fatal("default")
	}
}

// relay carries bytes both ways, and passes the client's EOF on so the
// server can finish.
func TestRelay(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		data, _ := io.ReadAll(c) // until the relayed EOF
		c.Write(bytes.ToUpper(data))
		c.Close()
	}()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := relay(conn.(*net.UnixConn), bytes.NewReader([]byte("hello rex")), &out); code != 0 || out.String() != "HELLO REX" {
		t.Fatalf("%d %q", code, out.String())
	}
}
