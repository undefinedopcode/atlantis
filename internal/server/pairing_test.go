package server

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/internal/identity"
)

// unixClient: a client of srv over a Unix socket (a local caller, a peer),
// at the given API revision.
func unixClient(t *testing.T, srv *Server, revision int) *rex {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.Handler(), ConnContext: identity.ConnContext}
	go hs.Serve(l)
	t.Cleanup(func() { hs.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws://localhost/api/control", &websocket.DialOptions{
		Subprotocols: []string{controlProtocol},
		HTTPClient: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseNow() })
	u := &rex{t: t, conn: conn}
	u.write(map[string]any{"type": "hello", "api_revision": revision, "api_min_revision": 8})
	u.welcome = u.read()
	return u
}

// atlantis can't pair devices: the pairing methods (revision 30) answer
// not_supported, after Rex's checks of the caller and the device ID, and
// server.status has no pairing member.
func TestPairing(t *testing.T) {
	srv, url := start(t)
	device := "nodekey:" + strings.Repeat("ab", 32)
	if _, e := connect(t, url, nil).call("server.pairing.close", map[string]any{}); e["code"] != "forbidden" {
		t.Errorf("over TCP: %v", e)
	}
	old := unixClient(t, srv, 29)
	if _, e := old.call("server.pairing.open", map[string]any{}); e["code"] != "revision_too_low" ||
		e["message"] != `method "server.pairing.open" needs API revision 30, but this connection uses revision 29 (the server supports 8 to 32)` {
		t.Errorf("at revision 29: %v", e)
	}
	u := unixClient(t, srv, apiRevision)
	for _, c := range []struct {
		method string
		args   map[string]any
		code   string
		msg    string
	}{
		{"open", map[string]any{"name": "Studio"}, "not_supported", "atlantis can't pair devices"},
		{"close", map[string]any{"ignored": 1}, "not_supported", "atlantis can't pair devices"},
		{"confirm", map[string]any{}, "bad_request", "device_id is required"},
		{"reject", map[string]any{"device_id": "x"}, "bad_request",
			`device_id is not a device ID. A device ID is "nodekey:" followed by 64 hex digits, as the pairing status shows it`},
		{"remove", map[string]any{"device_id": device + "0"}, "bad_request",
			`device_id is not a device ID. A device ID is "nodekey:" followed by 64 hex digits, as the pairing status shows it`},
		{"confirm", map[string]any{"device_id": device}, "not_supported", "atlantis can't pair devices"},
		{"remove", map[string]any{"device_id": strings.ToUpper(device[:8]) + device[8:]}, "bad_request", "device_id is not a device ID"},
	} {
		_, e := u.call("server.pairing."+c.method, c.args)
		if msg, _ := e["message"].(string); e["code"] != c.code || !strings.HasPrefix(msg, c.msg) {
			t.Errorf("%s %v: %v", c.method, c.args, e)
		}
	}
	if st := u.must("server.status", map[string]any{}); st["pairing"] != nil || st["api_revision"] != float64(32) {
		t.Errorf("status: %v", st)
	}
}
