package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/internal/identity"
)

// refusedDial dials expecting a refusal; it returns the status and the
// {error, code} reply.
func refusedDial(t *testing.T, url string, protos ...string) (int, map[string]any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{Subprotocols: protos})
	if err == nil {
		c.CloseNow()
		t.Fatalf("%s %v: connected", url, protos)
	}
	if resp == nil {
		t.Fatalf("%s %v: %v", url, protos, err)
	}
	body, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if json.Unmarshal(body, &m) != nil || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("%s %v: %d %q", url, protos, resp.StatusCode, body)
	}
	return resp.StatusCode, m
}

func connectAs(t *testing.T, url string, protos ...string) *rex {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, url+"/api/control", &websocket.DialOptions{Subprotocols: protos})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	r := &rex{t: t, conn: c}
	r.write(map[string]any{"type": "hello", "api_revision": apiRevision, "api_min_revision": 8,
		"client": map[string]any{"name": "test", "kind": "app", "platform": "linux"}})
	if r.welcome = r.read(); r.welcome["type"] != "welcome" {
		t.Fatalf("no welcome: %v", r.welcome)
	}
	return r
}

// closed says whether the server ended a connection (within a while).
func (r *rex) closed() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		if _, _, err := r.conn.Read(ctx); err != nil {
			return ctx.Err() == nil
		}
	}
}

func writeAccounts(t *testing.T, path, src string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Another account on this machine, and one that isn't.
func otherAccount(t *testing.T) string {
	me := self().Name
	for _, name := range []string{"root", "nobody", "daemon", "bin"} {
		if _, ok := lookupAccount(name); ok && name != me {
			return name
		}
	}
	t.Skip("no other account to ask for")
	return ""
}

const noSuchAccount = "no-such-account-x7"

func TestAccountRequestWithoutFile(t *testing.T) {
	_, url := startWith(t, Options{AccountsPath: filepath.Join(t.TempDir(), "accounts.jsonc")})
	me, other := self().Name, otherAccount(t)
	connectAs(t, url, controlProtocol)
	connectAs(t, url, controlProtocol, "rex.as."+me)
	connectAs(t, url, controlProtocol, "rex.as.")
	if st, m := refusedDial(t, url+"/api/control", controlProtocol, "rex.as."+other); st != 403 || m["code"] != "account_unavailable" ||
		m["error"] != "account "+other+" is not served here: this server runs as "+me {
		t.Fatalf("other account: %d %v", st, m)
	}
	if st, m := refusedDial(t, url+"/api/control", controlProtocol, "rex.as."+noSuchAccount); st != 400 || m["code"] != "account_unknown" {
		t.Fatalf("unknown account: %d %v", st, m)
	}
	if st, m := refusedDial(t, url+"/api/control", controlProtocol, "rex.as.a", "rex.as.b"); st != 400 || m["code"] != "account_token_duplicate" {
		t.Fatalf("two accounts: %d %v", st, m)
	}
	if st, m := refusedDial(t, url+"/api/data", terminalProtocol, "rex.as."+other); st != 403 || m["code"] != "account_unavailable" {
		t.Fatalf("data, other account: %d %v", st, m)
	}
}

func TestAccountsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.jsonc")
	me := self().Name
	writeAccounts(t, path, `{
	  // only the owner's devices, and anyone on this machine's loopback
	  "version": 1,
	  "accounts": { "`+me+`": { "principals": ["anonymous", "tailscale:me@example.com"] } },
	}`)
	srv, url := startWith(t, Options{AccountsPath: path})
	if err := srv.LoadAccounts(); err != nil || !srv.AccountsActive() {
		t.Fatalf("load: %v", err)
	}
	kept := connectAs(t, url, controlProtocol)
	named := connectAs(t, url, controlProtocol, "rex.as."+me)
	if st, m := refusedDial(t, url+"/api/control", controlProtocol, "rex.as."+noSuchAccount); st != 403 || m["code"] != "account_not_permitted" ||
		m["error"] != "anonymous may not act as "+noSuchAccount {
		t.Fatalf("not permitted: %d %v", st, m)
	}

	// A Tailscale caller, as the tailnet listener identifies one.
	as := func(p identity.Principal) string {
		hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			srv.Handler().ServeHTTP(w, r.WithContext(identity.With(r.Context(), p)))
		}))
		t.Cleanup(hs.Close)
		return "ws" + strings.TrimPrefix(hs.URL, "http")
	}
	owner := as(identity.Principal{Kind: "tailscale", User: "1", Login: "me@example.com", Node: "laptop"})
	friend := as(identity.Principal{Kind: "tailscale", User: "2", Login: "friend@example.com", Node: "desk"})
	ci := as(identity.Principal{Kind: "tailscale", User: "node:n1", Node: "runner", Tags: []string{"tag:ci"}})
	ownerConn := connectAs(t, owner, controlProtocol)
	if st, m := refusedDial(t, friend+"/api/control", controlProtocol); st != 403 || m["code"] != "account_not_listed" ||
		m["error"] != "tailscale:friend@example.com is not in the account policy" {
		t.Fatalf("friend: %d %v", st, m)
	}
	if st, m := refusedDial(t, ci+"/api/data", terminalProtocol); st != 403 || m["code"] != "account_not_listed" {
		t.Fatalf("ci: %d %v", st, m)
	}

	// A broken file keeps the previous policy, and every connection.
	writeAccounts(t, path, `{"version": 1, "accounts": {"x": {"principals": ["peer:*"]}}}`)
	res := srv.ReloadConfig()
	if d := res["diagnostics"].([]any); len(d) != 1 || !strings.Contains(d[0].(map[string]any)["message"].(string), `invalid identity selector "peer:*"`) {
		t.Fatalf("diagnostics %v", res["diagnostics"])
	}
	kept.must("server.whoami", map[string]any{})
	// So does a missing one, once a policy is in force.
	os.Remove(path)
	if d := srv.ReloadConfig()["diagnostics"].([]any); len(d) != 1 {
		t.Fatalf("missing file: %v", d)
	}
	connectAs(t, url, controlProtocol)

	// Reloading closes the connections whose access it removed, and only
	// those: the friend and the CI runner come in, anonymous callers go.
	writeAccounts(t, path, `{"version": 1, "accounts": {"`+me+`": {"principals": ["tailscale:*", "tailscale:tag:ci"]}}}`)
	srv.ReloadConfig()
	if !kept.closed() || !named.closed() {
		t.Fatal("anonymous connections survived the reload")
	}
	ownerConn.must("server.whoami", map[string]any{})
	connectAs(t, friend, controlProtocol)
	connectAs(t, ci, controlProtocol)
	if st, m := refusedDial(t, url+"/api/control", controlProtocol); st != 403 || m["code"] != "account_not_listed" ||
		m["error"] != "anonymous callers are not in the account policy" {
		t.Fatalf("anonymous after reload: %d %v", st, m)
	}

	// The server's own user on its socket is the account itself.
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
		t.Fatalf("own user on the socket: %v", err)
	}
	conn.CloseNow()
}

func TestAccountsFileRequired(t *testing.T) {
	dir := t.TempDir()
	srv := New(Options{AccountsPath: filepath.Join(dir, "none.jsonc"), AccountsRequired: true, Logf: t.Logf})
	defer srv.Close()
	if err := srv.LoadAccounts(); err == nil {
		t.Fatal("a missing file that was asked for loaded")
	}
	srv2 := New(Options{AccountsPath: filepath.Join(dir, "none.jsonc"), Logf: t.Logf})
	defer srv2.Close()
	if err := srv2.LoadAccounts(); err != nil || srv2.AccountsActive() {
		t.Fatalf("a missing default file: %v", err)
	}
	// A file that appears later comes in force at a reload.
	writeAccounts(t, filepath.Join(dir, "none.jsonc"), `{"version": 1}`)
	srv2.ReloadConfig()
	if !srv2.AccountsActive() {
		t.Fatal("not in force after reload")
	}
}
