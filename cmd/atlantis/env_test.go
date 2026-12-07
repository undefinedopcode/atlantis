package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// The tests name their servers: none may reach the one the terminal
// running them is in.
func TestMain(m *testing.M) {
	os.Unsetenv("REX_SERVER")
	os.Exit(m.Run())
}

// A command goes to the terminal's server ($REX_SERVER) unless -S names
// another; the server group stays with this host's.
func TestRexServerDefault(t *testing.T) {
	ts := startTestServer(t, "")
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir()) // this host's: nothing there
	t.Setenv("REX_SERVER", "unix://"+ts.sock)
	ts.ok(t, "new", "here")
	var out, errOut bytes.Buffer
	if code := runCLIWith(t.Context(), []string{"ls", "--autostart=false"}, 0, &out, &errOut); code != 0 || !strings.Contains(out.String(), "here") {
		t.Fatalf("ls with REX_SERVER: %d %s%s", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := runCLIWith(t.Context(), []string{"server", "status", "--autostart=false"}, 0, &out, &errOut); code == 0 {
		t.Fatalf("server status went to REX_SERVER's: %s", out.String())
	}
}
