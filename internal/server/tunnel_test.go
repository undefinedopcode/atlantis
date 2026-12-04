package server

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/pkg/model"
)

// echoServer answers each connection with "echo:" and what it sent, and
// "|eof" once the other side has finished sending.
func echoServer(t *testing.T, network, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						c.Write(append([]byte("echo:"), buf[:n]...))
					}
					if err != nil {
						c.Write([]byte("|eof"))
						return
					}
				}
			}()
		}
	}()
	return ln
}

// tunnelSession: a server, a client attached to a new session, and it.
func tunnelSession(t *testing.T, o Options) (*Server, string, *rex, string) {
	t.Helper()
	srv, url := startWith(t, o)
	r := connect(t, url, nil)
	sid := r.must("session.create", map[string]any{"label": "t"})["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	return srv, url, r, sid
}

func newTunnel(r *rex, sid, flavor string, opts map[string]any) (string, map[string]any) {
	p, e := r.call("session.new_block", map[string]any{"session_id": sid, "flavor": tunnelCreator + "." + flavor, "options": opts})
	if e != nil {
		return "", e
	}
	return p["block_id"].(string), nil
}

// connRequested: the next connection_requested (a session's terminals
// send block events of their own).
func connRequested(r *rex) map[string]any {
	for {
		if ev := r.event("block_event"); ev["name"] == "connection_requested" {
			return ev
		}
	}
}

func tunnelInfo(r *rex, sid, block string) map[string]any {
	return r.must("block.method", map[string]any{"session_id": sid, "block_id": block, "method": "info"})
}

func tunnelStream(t *testing.T, r *rex, url, sid, block, ref string) *websocket.Conn {
	t.Helper()
	tk := r.must("data.connect", map[string]any{"session_id": sid, "block_id": block, "data_ref_id": ref,
		"subprotocol": bytesProtocol})["ticket"].(string)
	return openBytes(t, url, tk)
}

func tsend(t *testing.T, ws *websocket.Conn, b string) {
	t.Helper()
	if err := ws.Write(context.Background(), websocket.MessageBinary, []byte(b)); err != nil {
		t.Fatal(err)
	}
}

// The rest of a stream: its messages, joined, with "<end>" for an empty one,
// and its close code.
func drain(t *testing.T, ws *websocket.Conn) (string, websocket.StatusCode) {
	t.Helper()
	code, msgs := closeCode(t, ws)
	var b strings.Builder
	for _, m := range msgs {
		if len(m) == 0 {
			b.WriteString("<end>")
		}
		b.Write(m)
	}
	return b.String(), code
}

// A dial tunnel (rex forward -L): each stream its owner opens is a new
// connection to the target; an empty message ends a side, and the stream
// closes 1000 once both have ended.
func TestTunnelDial(t *testing.T) {
	target := echoServer(t, "tcp", "127.0.0.1:0")
	_, url, r, sid := tunnelSession(t, Options{})
	port := target.Addr().(*net.TCPAddr).Port
	block, e := newTunnel(r, sid, "dial", map[string]any{"host": "127.0.0.1", "port": port, "client_address": "127.0.0.1:8080"})
	if e != nil {
		t.Fatal(e)
	}
	if ev := r.event("block_owner_changed"); ev["owner"] != r.welcome["client"].(map[string]any)["id"] || ev["reason"] != "create" {
		t.Errorf("owner: %v", ev)
	}
	desc := r.must("session.describe_block", map[string]any{"session_id": sid, "block_id": block})["block"].(map[string]any)
	if desc["placement"] != "detached" || desc["label"] != "dial" || desc["creator_name"] != tunnelCreator {
		t.Errorf("block: %v", desc)
	}
	ws := tunnelStream(t, r, url, sid, block, "conn:ONE")
	tsend(t, ws, "hello")
	time.Sleep(100 * time.Millisecond)
	info := tunnelInfo(r, sid, block)
	if info["flavor"] != "dial" || info["target"] != target.Addr().String() || info["client_address"] != "127.0.0.1:8080" ||
		info["connections"] != float64(1) || info["last_owner"] == nil {
		t.Errorf("info: %v", info)
	}
	tsend(t, ws, "")
	if got, code := drain(t, ws); got != "echo:hello|eof<end>" || code != websocket.StatusNormalClosure {
		t.Errorf("stream: %q %d", got, code)
	}

	// A target that isn't there: 1001.
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	block2, _ := newTunnel(r, sid, "dial", map[string]any{"host": "127.0.0.1", "port": deadPort})
	if _, code := drain(t, tunnelStream(t, r, url, sid, block2, "conn:TWO")); code != websocket.StatusGoingAway {
		t.Errorf("refused: %d", code)
	}

	// The block closing ends its streams: 4000.
	ws = tunnelStream(t, r, url, sid, block, "conn:THREE")
	tsend(t, ws, "x")
	time.Sleep(100 * time.Millisecond)
	r.must("block.close", map[string]any{"session_id": sid, "block_id": block})
	if got, code := drain(t, ws); got != "echo:x" || code != statusTunnelGone {
		t.Errorf("closed: %q %d", got, code)
	}
}

// A listen tunnel (rex forward -R): each connection is announced to the
// owner, which opens its stream; nobody else may. One nobody claims, or one
// that comes while the tunnel has no owner, is reset; the owner leaving ends
// what it had open.
func TestTunnelListen(t *testing.T) {
	old := tunnelClaimWait
	tunnelClaimWait = 300 * time.Millisecond
	defer func() { tunnelClaimWait = old }()
	_, url, r, sid := tunnelSession(t, Options{})
	block, e := newTunnel(r, sid, "listen", map[string]any{"port": 0, "client_target": "web:80"})
	if e != nil {
		t.Fatal(e)
	}
	info := tunnelInfo(r, sid, block)
	addr, _ := info["address"].(string)
	if !strings.HasPrefix(addr, "127.0.0.1:") || info["client_target"] != "web:80" || info["flavor"] != "listen" {
		t.Fatalf("info: %v", info)
	}
	me := r.welcome["client"].(map[string]any)["id"]
	other := connect(t, url, nil)
	other.must("session.attach", map[string]any{"session_id": sid})

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ev := connRequested(r)
	p := ev["payload"].(map[string]any)
	ref, _ := p["ref"].(string)
	if ev["name"] != "connection_requested" || ev["creator_name"] != tunnelCreator || p["client"] != me ||
		p["peer"] != c.LocalAddr().String() || len(ref) != len("conn:")+26 {
		t.Fatalf("event: %v", ev)
	}
	// Not another client's to open.
	if _, code := drain(t, tunnelStream(t, other, url, sid, block, ref)); code != websocket.StatusGoingAway {
		t.Errorf("another client's claim: %d", code)
	}
	ws := tunnelStream(t, r, url, sid, block, ref)
	c.Write([]byte("ping"))
	c.(*net.TCPConn).CloseWrite()
	_, m, _ := ws.Read(context.Background())
	_, end, _ := ws.Read(context.Background())
	if string(m) != "ping" || len(end) != 0 {
		t.Errorf("from the connection: %q %q", m, end)
	}
	tsend(t, ws, "pong")
	tsend(t, ws, "")
	got, _ := io.ReadAll(c)
	if _, code := drain(t, ws); string(got) != "pong" || code != websocket.StatusNormalClosure {
		t.Errorf("to the connection: %q, %d", got, code)
	}

	// Unclaimed: reset.
	c2, _ := net.Dial("tcp", addr)
	connRequested(r)
	c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Errorf("unclaimed: %v", err)
	}

	// The owner goes: its stream ends 1001, and the tunnel turns
	// connections away until it has an owner again.
	c3, _ := net.Dial("tcp", addr)
	ref3 := connRequested(r)["payload"].(map[string]any)["ref"].(string)
	ws3 := tunnelStream(t, r, url, sid, block, ref3)
	r.conn.Close(websocket.StatusNormalClosure, "")
	if ev := other.event("block_owner_changed"); ev["previous"] != me || ev["owner"] != nil {
		t.Errorf("owner gone: %v", ev)
	}
	if _, code := drain(t, ws3); code != websocket.StatusGoingAway {
		t.Errorf("owner gone, stream: %d", code)
	}
	c3.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c3.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Errorf("owner gone, connection: %v", err)
	}
	c4, err := net.Dial("tcp", addr)
	if err == nil {
		c4.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c4.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
			t.Errorf("no owner, new connection: %v", err)
		}
	}
	if info := tunnelInfo(other, sid, block); info["last_owner"] != me {
		t.Errorf("last_owner: %v", info)
	}
	// Taken over (as rex forward new does when run again).
	other.must("session.own_block", map[string]any{"session_id": sid, "block_ids": []any{block}, "mode": "take"})
	c5, _ := net.Dial("tcp", addr)
	for {
		p := connRequested(other)["payload"].(map[string]any)
		if p["peer"] == c5.LocalAddr().String() {
			if p["client"] != other.welcome["client"].(map[string]any)["id"] {
				t.Errorf("after take: %v", p)
			}
			break
		}
	}
}

// Unix sockets (API revision 28): a dial to one, and a listen on one made
// 0600 in directories made 0700, replacing a stale socket, refusing a live
// one or another file, and removed when the tunnel closes.
func TestTunnelUnixSockets(t *testing.T) {
	dir, _ := os.MkdirTemp("/tmp", "atl-un-")
	defer os.RemoveAll(dir)
	target := filepath.Join(dir, "target.sock")
	echoServer(t, "unix", target)
	_, url, r, sid := tunnelSession(t, Options{})
	block, e := newTunnel(r, sid, "dial", map[string]any{"path": target})
	if e != nil {
		t.Fatal(e)
	}
	ws := tunnelStream(t, r, url, sid, block, "conn:U")
	tsend(t, ws, "hi")
	tsend(t, ws, "")
	if got, code := drain(t, ws); got != "echo:hi|eof<end>" || code != websocket.StatusNormalClosure {
		t.Errorf("dial: %q %d", got, code)
	}

	sock := filepath.Join(dir, "new", "deeper", "l.sock")
	block, e = newTunnel(r, sid, "listen", map[string]any{"path": sock})
	if e != nil {
		t.Fatal(e)
	}
	if info := tunnelInfo(r, sid, block); info["address"] != sock || info["requested_path"] != sock {
		t.Errorf("info: %v", info)
	}
	fi, err := os.Stat(sock)
	di, _ := os.Stat(filepath.Dir(sock))
	if err != nil || fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
		t.Errorf("socket %v %v, directory %v", fi.Mode(), err, di.Mode())
	}
	if _, e := newTunnel(r, sid, "listen", map[string]any{"path": sock}); e["code"] != "conflict" {
		t.Errorf("in use: %v", e)
	}
	r.must("block.close", map[string]any{"session_id": sid, "block_id": block})
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Errorf("not removed: %v", err)
	}
	// A stale socket is replaced; another file is refused.
	l, _ := net.Listen("unix", sock)
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if _, e := newTunnel(r, sid, "listen", map[string]any{"path": sock}); e != nil {
		t.Errorf("stale: %v", e)
	}
	file := filepath.Join(dir, "file")
	os.WriteFile(file, nil, 0o600)
	if _, e := newTunnel(r, sid, "listen", map[string]any{"path": file}); !strings.Contains(e["message"].(string), "the path exists and is not a socket") {
		t.Errorf("file: %v", e)
	}
}

// Options are refused in Rex's words.
func TestTunnelOptions(t *testing.T) {
	_, _, r, sid := tunnelSession(t, Options{})
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	for _, c := range []struct {
		flavor string
		opts   map[string]any
		code   string
		msg    string
	}{
		{"dial", map[string]any{}, "bad_request", "streamrelay: dialer needs a host or a path"},
		{"dial", map[string]any{"host": "h"}, "bad_request", "streamrelay: dialer needs a port"},
		{"dial", map[string]any{"host": "h", "port": 70000}, "bad_request",
			"decoding flavor options: json: cannot unmarshal number 70000 into Go struct field DialOptions.port of type uint16"},
		{"dial", map[string]any{"host": "h", "port": "80"}, "bad_request",
			"decoding flavor options: json: cannot unmarshal string into Go struct field DialOptions.port of type uint16"},
		{"dial", map[string]any{"host": "h", "port": 80, "path": "/x"}, "bad_request", "give either path or host and port, not both"},
		{"dial", map[string]any{"path": "rel"}, "bad_request", `path: "rel" is not an absolute path and does not start with ~/`},
		{"dial", map[string]any{"host": "h", "port": 80, "bogus": 1}, "bad_request", `decoding flavor options: json: unknown field "bogus"`},
		{"dial", map[string]any{"host": "h", "port": 80, "client_address": strings.Repeat("x", 256)}, "bad_request",
			"client_address is 256 bytes, longer than 255"},
		{"listen", map[string]any{"address": "localhost"}, "bad_request", `listen address: ParseAddr("localhost"): unable to parse IP`},
		{"listen", map[string]any{"port": busy.Addr().(*net.TCPAddr).Port}, "conflict", "address already in use"},
		{"listen", map[string]any{"address": "127.0.0.1", "path": "/x"}, "bad_request", "give either path or address and port, not both"},
		{"listen", map[string]any{"ssh_agent": true, "path": "/x"}, "bad_request", "an ssh_agent tunnel takes no address, port or path"},
		{"listen", map[string]any{"client_target": strings.Repeat("x", 256)}, "bad_request", "client_target is 256 bytes, longer than 255"},
	} {
		_, e := newTunnel(r, sid, c.flavor, c.opts)
		msg, _ := e["message"].(string)
		if e == nil || e["code"] != c.code || !strings.HasPrefix(msg, `creating "`+tunnelCreator+"."+c.flavor+`": `) || !strings.Contains(msg, c.msg) {
			t.Errorf("%s %v: %v", c.flavor, c.opts, e)
		}
	}
	// "~/" is the server's home.
	home, _ := os.UserHomeDir()
	block, _ := newTunnel(r, sid, "dial", map[string]any{"path": "~/x.sock"})
	if info := tunnelInfo(r, sid, block); info["target"] != filepath.Join(home, "x.sock") || info["requested_path"] != "~/x.sock" {
		t.Errorf("~/: %v", info)
	}
	// Listed as Rex lists it.
	var found bool
	for _, c := range r.must("block_creator.list", map[string]any{})["creators"].([]any) {
		if c := c.(map[string]any); c["name"] == tunnelCreator {
			found = len(c["flavors"].([]any)) == 2 && c["host_id"] != nil
		}
	}
	if !found {
		t.Error("not in block_creator.list")
	}
}

// An SSH agent tunnel (API revision 29): every terminal of its session,
// those already open too, reaches it through SSH_AUTH_SOCK while it's up,
// and the server's own agent otherwise. One per session.
func TestTunnelSSHAgent(t *testing.T) {
	ambient := filepath.Join(t.TempDir(), "ambient.sock")
	t.Setenv("SSH_AUTH_SOCK", ambient)
	_, url, r, sid := tunnelSession(t, Options{})
	dir := realTempDir(t)
	out := filepath.Join(dir, "sock")
	r.must("session.new_window", map[string]any{"session_id": sid, "layout": map[string]any{"block": map[string]any{
		"flavor": shellFlavor, "options": map[string]any{"cwd": dir, "shell": "/bin/sh",
			"command": []any{"/bin/sh", "-c", `printf %s "$SSH_AUTH_SOCK" > ` + out + `; sleep 30`}}}}})
	var link string
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && link == ""; time.Sleep(50 * time.Millisecond) {
		b, _ := os.ReadFile(out)
		link = string(b)
	}
	resolve := func() string {
		s, _ := os.Readlink(link)
		final, _ := os.Readlink(s)
		return final
	}
	if !strings.Contains(filepath.Base(link), "t-") || resolve() != ambient {
		t.Fatalf("SSH_AUTH_SOCK %q leads to %q, want %q", link, resolve(), ambient)
	}
	block, e := newTunnel(r, sid, "listen", map[string]any{"ssh_agent": true})
	if e != nil {
		t.Fatal(e)
	}
	info := tunnelInfo(r, sid, block)
	if info["ssh_agent"] != true || resolve() != info["address"] {
		t.Errorf("with the tunnel: %q, info %v", resolve(), info)
	}
	if _, e := newTunnel(r, sid, "listen", map[string]any{"ssh_agent": true}); e["code"] != "conflict" {
		t.Errorf("a second: %v", e)
	}
	// A connection to the agent goes to the owner, as any other.
	c, err := net.Dial("unix", link)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ref := connRequested(r)["payload"].(map[string]any)["ref"].(string)
	ws := tunnelStream(t, r, url, sid, block, ref)
	c.Write([]byte("agent?"))
	if _, m, _ := ws.Read(context.Background()); string(m) != "agent?" {
		t.Errorf("through the agent link: %q", m)
	}
	r.must("block.close", map[string]any{"session_id": sid, "block_id": block})
	if resolve() != ambient {
		t.Errorf("after: %q", resolve())
	}
}

// Tunnels come back after a restart, with no owner, a listen on port 0 on
// a new port.
func TestTunnelRestore(t *testing.T) {
	state := t.TempDir()
	srv, _, r, sid := tunnelSession(t, Options{StateDir: state, Persist: true})
	listen, _ := newTunnel(r, sid, "listen", map[string]any{"port": 0, "client_target": "x:1"})
	dial, _ := newTunnel(r, sid, "dial", map[string]any{"host": "127.0.0.1", "port": 9, "client_address": "y:2"})
	srv.Close()
	srv2, url2 := startWith(t, Options{StateDir: state, Persist: true})
	srv2.SetHostID(srv.hostID)
	if n, err := srv2.RestoreSessions(); err != nil || n != 1 {
		t.Fatalf("restored %d: %v", n, err)
	}
	r2 := connect(t, url2, nil)
	r2.must("session.attach", map[string]any{"session_id": sid})
	li := tunnelInfo(r2, sid, listen)
	di := tunnelInfo(r2, sid, dial)
	if li["client_target"] != "x:1" || !strings.HasPrefix(li["address"].(string), "127.0.0.1:") || li["last_owner"] != nil ||
		di["target"] != "127.0.0.1:9" || di["client_address"] != "y:2" {
		t.Errorf("restored: %v %v", li, di)
	}
	if b := r2.must("session.describe_block", map[string]any{"session_id": sid, "block_id": listen})["block"].(map[string]any); b["owner"] != nil {
		t.Errorf("restored with an owner: %v", b)
	}
}

func TestSaveDetached(t *testing.T) {
	v := &model.Session{ID: "s", Blocks: map[string]*model.Block{"a": {ID: "a", Flavor: "f"}, "b": {ID: "b", Flavor: "g"}}}
	saved := v.SaveWith(nil, func(b *model.Block) bool { return b.ID == "a" })
	if len(saved.Blocks) != 1 || !saved.Blocks[0].Detached {
		t.Fatalf("saved: %+v", saved.Blocks)
	}
	back, err := saved.Restore()
	if err != nil || back.Blocks["a"] == nil || back.Blocks["b"] != nil {
		t.Errorf("restored: %v %v", back.Blocks, err)
	}
}
