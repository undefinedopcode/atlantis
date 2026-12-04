package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/server"
	"github.com/undefinedopcode/atlantis/internal/tailnet"
)

// fakeNode: a Tailscale node that "reaches" every tailnet address at to.
type fakeNode struct {
	to     string
	dialed []string
}

func (f *fakeNode) Status() tailnet.Status               { return tailnet.Status{State: "running", Outbound: true} }
func (f *fakeNode) Enable(tailnet.Config, string) error  { return nil }
func (f *fakeNode) Disable(context.Context, bool) error  { return nil }
func (f *fakeNode) Login(context.Context) error          { return nil }
func (f *fakeNode) Rename(context.Context, string) error { return nil }
func (f *fakeNode) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	f.dialed = append(f.dialed, addr)
	return (&net.Dialer{}).DialContext(ctx, network, f.to)
}

// A server address on the tailnet is reached through the local server's
// node (API revision 32), data streams too.
func TestDialThroughTailnet(t *testing.T) {
	remote := server.New(server.Options{Shell: "/bin/sh", Logf: func(string, ...any) {}})
	rs := httptest.NewUnstartedServer(remote.Handler())
	rs.Config.ConnContext = identity.ConnContext
	rs.Start()
	t.Cleanup(func() { remote.Close(); rs.Close() })

	dir, _ := os.MkdirTemp("", "atlc")
	t.Cleanup(func() { os.RemoveAll(dir) })
	local := server.New(server.Options{Shell: "/bin/sh", StateDir: filepath.Join(dir, "state"), Logf: func(string, ...any) {}})
	node := &fakeNode{to: rs.Listener.Addr().String()}
	local.SetTailnet(node)
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: local.Handler(), ConnContext: identity.ConnContext}
	go hs.Serve(l)
	t.Cleanup(func() { local.Close(); hs.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	lc, err := Dial(ctx, Endpoint{Socket: sock}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort("studio.tail1234.ts.net", strings.TrimPrefix(rs.Listener.Addr().String(), "127.0.0.1:"))
	if _, err := lc.Call(ctx, "hosts.put", object{"host": object{"label": "studio", "endpoints": []any{addr}}}); err != nil {
		t.Fatal(err)
	}
	lc.Close()

	ep, _ := ParseEndpoint(addr, "")
	c, err := Dial(ctx, ep, Options{TailnetVia: sock})
	if err != nil {
		t.Fatalf("through the node: %v", err)
	}
	defer c.Close()
	st, err := c.Call(ctx, "server.status", object{})
	if err != nil || st["instance_id"] == nil {
		t.Fatalf("status %v %v", st, err)
	}
	if len(node.dialed) != 1 || node.dialed[0] != addr {
		t.Errorf("dialed %v, want %s", node.dialed, addr)
	}
}

// When the local server can't, the client goes by its own network.
func TestTailnetFallback(t *testing.T) {
	var direct []string
	base := &http.Client{Transport: &http.Transport{DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
		direct = append(direct, addr)
		return nil, errors.New("stub")
	}}}
	hc := viaTailnet(base, filepath.Join(t.TempDir(), "none"))
	hc.Get("http://studio.tail1234.ts.net:7297/")
	hc.Get("http://example.com:80/")
	if len(direct) != 2 || direct[0] != "studio.tail1234.ts.net:7297" || direct[1] != "example.com:80" {
		t.Errorf("direct: %v", direct)
	}
	for h, want := range map[string]bool{"studio.tail1234.ts.net": true, "STUDIO.TAIL1234.TS.NET.": true, "ts.net": false,
		"100.64.0.1": true, "100.128.0.1": false, "[fd7a:115c:a1e0::1]": true, "example.com": false} {
		if IsTailnetHost(h) != want {
			t.Errorf("IsTailnetHost(%s) = %v", h, !want)
		}
	}
}
