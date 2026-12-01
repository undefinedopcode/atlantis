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
)

// localServer runs a server on a Unix socket for a test.
func localServer(t *testing.T) Endpoint {
	t.Helper()
	dir, err := os.MkdirTemp("", "atlc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	srv := server.New(server.Options{Shell: "/bin/sh", ConfigPath: filepath.Join(dir, "init.lua"),
		StateDir: filepath.Join(dir, "state"), Logf: func(string, ...any) {}})
	srv.LoadConfig()
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.Handler(), ConnContext: identity.ConnContext}
	go hs.Serve(l)
	t.Cleanup(func() { srv.Close(); hs.Close() })
	return Endpoint{Socket: sock}
}

func TestParseEndpointAccount(t *testing.T) {
	ep, err := ParseEndpoint("https://bob@example.com:8443/x", "")
	if err != nil {
		t.Fatal(err)
	}
	if ep.URL != "wss://example.com:8443/api/control" || ep.Account != "bob" {
		t.Fatalf("%+v", ep)
	}
	if got := ep.String(); got != "wss://bob@example.com:8443/api/control" {
		t.Fatalf("String %q", got)
	}
}

// The revision asked for, and a reconnect token giving back the client.
func TestDialRevisionReconnect(t *testing.T) {
	ep := localServer(t)
	ctx := context.Background()
	c, err := Dial(ctx, ep, Options{Name: "test", Kind: "app", Revision: MaxRevision})
	if err != nil {
		t.Fatal(err)
	}
	if c.Revision() != MaxRevision {
		t.Fatalf("revision %d", c.Revision())
	}
	if c.Server()["instance_id"] == nil {
		t.Fatalf("no instance id in %v", c.Server())
	}
	id, token := c.ClientID(), c.ReconnectToken()
	if token == "" || c.Resumed() {
		t.Fatalf("token %q resumed %v", token, c.Resumed())
	}
	c.Close()
	<-c.Done()
	c2, err := Dial(ctx, ep, Options{Name: "test", Kind: "app", ReconnectToken: token})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if !c2.Resumed() || c2.ClientID() != id {
		t.Fatalf("not given back: %s resumed %v (was %s)", c2.ClientID(), c2.Resumed(), id)
	}
	if c2.Revision() != 18 {
		t.Fatalf("default revision %d", c2.Revision())
	}
}

// Manual: a refusal says what the server takes; the account goes as a
// subprotocol, and headers go along.
func TestDialManual(t *testing.T) {
	var protos, auth string
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protos, auth = r.Header.Get("Sec-WebSocket-Protocol"), r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"sign in first","code":"unauthorized","methods":["ssh","oidc"]}`))
	}))
	defer hs.Close()
	t.Setenv(AuthCommandEnv, "false") // not run
	ep, _ := ParseEndpoint(strings.Replace(hs.URL, "http://", "http://bob@", 1), "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := Dial(ctx, ep, Options{Manual: true, Header: http.Header{"Authorization": {"Bearer x"}}})
	var r *Refused
	if !errors.As(err, &r) {
		t.Fatalf("not a refusal: %v", err)
	}
	if r.Status != 401 || r.Message != "sign in first" || !r.Offers("ssh") || !r.Offers("oidc") || r.Offers("pw") {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(protos, "rex.as.bob") || !strings.Contains(protos, Protocol) || auth != "Bearer x" {
		t.Fatalf("protocols %q auth %q", protos, auth)
	}
}
