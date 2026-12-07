package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/tailnet"
	"github.com/undefinedopcode/atlantis/pkg/config"
)

type rex struct {
	t       *testing.T
	conn    *websocket.Conn
	next    int
	welcome map[string]any
	events  []map[string]any
}

func start(t *testing.T) (*Server, string) {
	t.Helper()
	return startWith(t, Options{})
}

func startWith(t *testing.T, o Options) (*Server, string) {
	t.Helper()
	// Connections log as they close, which can be after the test has ended;
	// t.Logf mustn't be called then.
	var mu sync.Mutex
	done := false
	logf := func(f string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		if !done {
			t.Logf(f, a...)
		}
	}
	t.Cleanup(func() { mu.Lock(); done = true; mu.Unlock() })
	o.Shell, o.Logf = "/bin/sh", logf
	// Terminals' SSH agent links (agent.go) go somewhere of the test's own,
	// short enough for a socket path.
	if rt, err := os.MkdirTemp("/tmp", "atl-rt-"); err == nil {
		t.Cleanup(func() { os.RemoveAll(rt) })
		t.Setenv("XDG_RUNTIME_DIR", rt)
	}
	srv := New(o)
	srv.LoadConfig()
	hs := httptest.NewUnstartedServer(srv.Handler())
	hs.Config.ConnContext = identity.ConnContext
	hs.Start()
	t.Cleanup(func() { srv.Close(); hs.Close() })
	return srv, "ws" + strings.TrimPrefix(hs.URL, "http")
}

func dial(t *testing.T, url, path, proto string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, url+path, &websocket.DialOptions{Subprotocols: []string{proto}})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadLimit(64 << 20)
	t.Cleanup(func() { c.CloseNow() })
	return c
}

func connect(t *testing.T, url string, hello map[string]any) *rex {
	t.Helper()
	r := &rex{t: t, conn: dial(t, url, "/api/control", controlProtocol)}
	if hello == nil {
		hello = map[string]any{}
	}
	hello["type"] = "hello"
	if _, ok := hello["api_revision"]; !ok {
		hello["api_revision"], hello["api_min_revision"] = apiRevision, 8
	}
	if _, ok := hello["client"]; !ok {
		hello["client"] = map[string]any{"name": "test", "kind": "app", "platform": "linux"}
	}
	r.write(hello)
	r.welcome = r.read()
	if r.welcome["type"] != "welcome" {
		t.Fatalf("no welcome: %v", r.welcome)
	}
	return r
}

func (r *rex) write(v any) {
	data, _ := json.Marshal(v)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.conn.Write(ctx, websocket.MessageText, data); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rex) read() map[string]any {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := r.conn.Read(ctx)
	if err != nil {
		r.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		r.t.Fatal(err)
	}
	return m
}

// call sends a request and returns its response, keeping events met on the
// way.
func (r *rex) call(method string, payload map[string]any) (map[string]any, map[string]any) {
	r.t.Helper()
	r.next++
	id := fmt.Sprint(r.next)
	r.write(map[string]any{"type": "request", "id": id, "method": method, "payload": payload})
	for {
		m := r.read()
		if m["type"] == "event" {
			r.events = append(r.events, m)
			continue
		}
		if m["type"] == "response" && m["id"] == id {
			p, _ := m["payload"].(map[string]any)
			e, _ := m["error"].(map[string]any)
			return p, e
		}
	}
}

func (r *rex) must(method string, payload map[string]any) map[string]any {
	r.t.Helper()
	p, e := r.call(method, payload)
	if e != nil {
		r.t.Fatalf("%s: %v", method, e)
	}
	return p
}

// event waits for a (session) event by name.
func (r *rex) event(name string) map[string]any {
	r.t.Helper()
	match := func(m map[string]any) map[string]any {
		p := m["payload"].(map[string]any)
		if p["type"] == "session_event" {
			ev := p["payload"].(map[string]any)["event"].(map[string]any)
			if ev["type"] == name {
				return ev["payload"].(map[string]any)
			}
		} else if p["type"] == name {
			return p["payload"].(map[string]any)
		}
		return nil
	}
	for i, m := range r.events {
		if p := match(m); p != nil {
			r.events = append(r.events[:i:i], r.events[i+1:]...)
			return p
		}
	}
	for {
		m := r.read()
		if m["type"] != "event" {
			continue
		}
		if p := match(m); p != nil {
			return p
		}
	}
}

type stream struct {
	conn  *websocket.Conn
	token []byte
	nonce uint64
	got   []byte
}

func openData(t *testing.T, url string, hello []byte) (*stream, []byte) {
	t.Helper()
	c := dial(t, url, "/api/data", terminalProtocol)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageBinary, hello); err != nil {
		t.Fatal(err)
	}
	_, reply, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if reply[0] != 0x81 {
		return &stream{conn: c}, reply
	}
	if len(reply) != 32 {
		t.Fatalf("welcome is %d bytes", len(reply))
	}
	return &stream{conn: c, token: reply[1:17], nonce: binary.LittleEndian.Uint64(reply[24:])}, reply
}

func ticketHello(t *testing.T, ticket string) []byte {
	raw, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil || len(raw) != 16 {
		t.Fatalf("ticket %q is not 16 bytes of base64url", ticket)
	}
	return append([]byte{0x01}, raw...)
}

func (s *stream) until(t *testing.T, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for !bytes.Contains(s.got, []byte(want)) {
		_, data, err := s.conn.Read(ctx)
		if err != nil {
			t.Fatalf("waiting for %q: %v (have %q)", want, err, tail(s.got))
		}
		s.got = append(s.got, data...)
	}
}

func tail(b []byte) []byte {
	if len(b) > 300 {
		return b[len(b)-300:]
	}
	return b
}

func typeText(r *rex, session, block, text string) {
	for _, ch := range text {
		k := map[string]any{"text": string(ch), "action": "press", "mods": ""}
		switch {
		case ch == '\r':
			k = map[string]any{"key": "enter", "text": "", "action": "press"}
		case ch >= 'a' && ch <= 'z':
			k["key"] = "key_" + string(ch)
		case ch == ' ':
			k["key"] = "space"
		case ch >= '0' && ch <= '9':
			k["key"] = "digit_" + string(ch)
		default:
			k["key"] = "unidentified"
		}
		r.must("client.key", map[string]any{"session_id": session, "block_id": block, "key": k})
	}
}

func TestHandshake(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	if r.welcome["api_revision"] != float64(apiRevision) || r.welcome["protocol"] != controlProtocol {
		t.Fatalf("welcome %v", r.welcome)
	}
	c := r.welcome["client"].(map[string]any)
	if !strings.HasPrefix(c["id"].(string), "client:") || c["reconnect_token"] == "" {
		t.Fatalf("client %v", c)
	}
	// An older client range is met at its top.
	old := connect(t, url, map[string]any{"api_revision": 12, "api_min_revision": 8})
	if old.welcome["api_revision"] != 12.0 {
		t.Fatal("revision 12")
	}
	// No overlap: refused.
	conn := dial(t, url, "/api/control", controlProtocol)
	r2 := &rex{t: t, conn: conn}
	r2.write(map[string]any{"type": "hello", "api_revision": 40, "api_min_revision": apiRevision + 1})
	if m := r2.read(); m["type"] != "error" {
		t.Fatalf("expected a refusal, got %v", m)
	}
	// A browser (it sends Origin) is refused.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, resp, err := websocket.Dial(ctx, url+"/api/control", &websocket.DialOptions{Subprotocols: []string{controlProtocol},
		HTTPHeader: http.Header{"Origin": []string{"https://evil.example"}}})
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("origin: %v %v", err, resp)
	}
}

func TestReconnectKeepsIdentity(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	c := r.welcome["client"].(map[string]any)
	r.conn.Close(websocket.StatusNormalClosure, "")
	var again *rex
	for i := 0; i < 50; i++ { // the server notices the close
		again = connect(t, url, map[string]any{"reconnect_token": c["reconnect_token"]})
		if again.welcome["client"].(map[string]any)["resumed"] == true {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	ac := again.welcome["client"].(map[string]any)
	if ac["resumed"] != true || ac["id"] != c["id"] {
		t.Fatalf("not resumed: %v", ac)
	}
}

// session.create's last initial window is the active one, as in Rex.
func TestCreateLastWindowActive(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	shell := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"sh"}}}}
	created := r.must("session.create", map[string]any{"initial_windows": []any{
		map[string]any{"window_label": "one", "layout": shell}, map[string]any{"window_label": "two", "layout": shell}}})
	last := created["initial_windows"].([]any)[1].(map[string]any)["window_id"]
	view := r.must("session.attach", map[string]any{"session_id": created["session_id"]})["view"].(map[string]any)
	if view["active_window_id"] != last {
		t.Fatalf("active %v, want the last window %v", view["active_window_id"], last)
	}
}

// initial_input is typed into the block once its program is ready, as in
// Rex.
func TestInitialInput(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	shell := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{
		"command": []any{"sh"}, "initial_input": "echo typed-$((40+2))\r"}}}
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": shell}}})
	sid := created["session_id"]
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0]
	r.must("session.attach", map[string]any{"session_id": sid})
	screen := ""
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		screen = r.must("com.superlogical.terminal.format", map[string]any{"session_id": sid, "block_id": block,
			"args": map[string]any{"trim": true}})["content"].(string)
		if strings.Contains(screen, "typed-42") {
			return
		}
	}
	t.Fatalf("initial_input not run: %q", screen)
}

func TestSessionTerminalAndStream(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "all"})
	created := r.must("session.create", map[string]any{"label": "work",
		"initial_windows": []any{map[string]any{"layout": map[string]any{"block": map[string]any{"flavor": shellFlavor,
			"options": map[string]any{"command": []any{"sh"}}}}}}})
	sid := created["session_id"].(string)
	if ev := r.event("session_created"); ev["session"].(map[string]any)["label"] != "work" {
		t.Fatalf("session_created %v", ev)
	}
	if _, e := r.call("session.view", map[string]any{"session_id": sid}); e["code"] != "conflict" {
		t.Fatal("view needs an attachment")
	}
	view := r.must("session.attach", map[string]any{"session_id": sid})["view"].(map[string]any)
	w := view["windows"].([]any)[0].(map[string]any)
	block := w["focused_block_id"].(string)

	// A second client bootstraps into it and gets a ticket for the block.
	r2 := connect(t, url, nil)
	boot := r2.must("session.bootstrap", map[string]any{"event_scope": "all", "attach_session_ids": []any{sid},
		"data_tickets": []any{map[string]any{"creator_name": terminalCreator, "data_ref_id": "terminal", "subprotocol": terminalProtocol}}})
	if boot["selected_session"] != nil || len(boot["attached_sessions"].([]any)) != 1 {
		t.Fatalf("bootstrap %v", boot)
	}
	tk := boot["data_tickets"].([]any)[0].(map[string]any)
	if tk["block_id"] != block {
		t.Fatal("ticket for the block")
	}
	st, reply := openData(t, url, ticketHello(t, tk["ticket"].(string)))
	if reply[0] != 0x81 || st.nonce == 0 {
		t.Fatalf("data welcome %x", reply)
	}
	// A ticket works once.
	if _, again := openData(t, url, ticketHello(t, tk["ticket"].(string))); again[0] != 0x82 {
		t.Fatal("ticket reused")
	}
	st.until(t, "GHOSTSNP\x01\x00")

	// Own it, size it, type into it, see the output.
	r.must("session.own_block", map[string]any{"session_id": sid, "block_ids": []any{block}})
	if ev := r.event("block_owner_changed"); ev["owner"] != r.welcome["client"].(map[string]any)["id"] {
		t.Fatalf("owner %v", ev)
	}
	r.must("com.superlogical.terminal.resize", map[string]any{"session_id": sid, "block_id": block,
		"args": map[string]any{"columns": 90, "rows": 20, "cell_width_px": 9, "cell_height_px": 18}})
	st.until(t, fmt.Sprintf("\x1b_rex1;%d;{\"cell_height_px\":18,\"cell_width_px\":9,\"cols\":90", st.nonce))
	typeText(r, sid, block, "echo ab$((6*7))\r")
	st.until(t, "ab42")
	r.must("block.event", map[string]any{"session_id": sid, "block_id": block,
		"event": map[string]any{"type": "paste", "payload": map[string]any{"text": "echo pasted"}}})
	typeText(r, sid, block, "\r") // bracketed paste: Enter runs it
	st.until(t, "pasted\r\n")

	// Drop the connection and resume from what was received.
	received := uint64(len(st.got))
	st.conn.CloseNow()
	typeText(r, sid, block, "echo while away\r")
	resume := append(append([]byte{0x02}, st.token...), binary.LittleEndian.AppendUint64(nil, received)...)
	var st2 *stream
	for i := 0; i < 50; i++ {
		var reply []byte
		st2, reply = openData(t, url, resume)
		if reply[0] == 0x81 {
			break
		}
		time.Sleep(20 * time.Millisecond) // the server hasn't seen the drop yet
	}
	if st2.nonce != st.nonce {
		t.Fatal("resume keeps the nonce")
	}
	st2.until(t, "while away")
	if bytes.Contains(st2.got, []byte("GHOSTSNP")) {
		t.Fatal("a resume carries no new snapshot")
	}

	// Title and process queries.
	typeText(r, sid, block, "printf '\\033]2;hello title\\007'\r")
	if ev := r.event("block_event"); ev["name"] != "title_changed" && ev["name"] != "size_changed" {
		t.Logf("first block event: %v", ev)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		p := r.must("com.superlogical.terminal.title", map[string]any{"session_id": sid, "block_id": block, "args": map[string]any{}})
		if p["title"] == "hello title" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("title %v", p)
		}
		time.Sleep(20 * time.Millisecond)
	}
	proc := r.must("com.superlogical.terminal.process", map[string]any{"session_id": sid, "block_id": block, "args": map[string]any{}})
	if proc["foreground"].(map[string]any)["name"] != "sh" {
		t.Logf("process %v", proc)
	}

	// The shell exits: the stream ends with 4000; the session stays,
	// windowless, as Rex keeps it, until session.destroy.
	typeText(r, sid, block, "exit\r")
	r.event("block_closed")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		_, _, err := st2.conn.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) != statusBlockGone {
				t.Fatalf("close: %v", err)
			}
			break
		}
	}
	if v := r.must("session.view", map[string]any{"session_id": sid}); v["windows"] != nil && len(v["windows"].([]any)) != 0 {
		t.Fatalf("emptied session: %v", v)
	}
	r.must("session.destroy", map[string]any{"session_id": sid})
	if ev := r.event("session_destroyed"); ev["session_id"] != sid {
		t.Fatal("session destroyed")
	}
	if _, e := r.call("session.destroy", map[string]any{"session_id": sid}); e["code"] != "session_not_found" {
		t.Fatalf("destroyed twice: %v", e)
	}
}

func TestLayoutAndNavigation(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "all"})
	shell := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"cat"}}}}
	sid := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": shell}}})["session_id"].(string)
	view := r.must("session.attach", map[string]any{"session_id": sid})["view"].(map[string]any)
	win := view["windows"].([]any)[0].(map[string]any)
	wid, a := win["window_id"].(string), win["focused_block_id"].(string)

	split := r.must("session.new_split", map[string]any{"session_id": sid, "anchor_id": a,
		"direction": "horizontal", "side": "after", "focus": true, "layout": shell})
	b := split["block_ids"].([]any)[0].(string)
	rev := split["revision"].(float64)
	// The anchor (anchor_id since API revision 1), and the split made.
	if ids, _ := split["split_ids"].([]any); split["anchor_id"] != a || len(ids) != 1 ||
		!strings.HasPrefix(fmt.Sprint(ids[0]), "split") {
		t.Fatalf("new_split reply: %v", split)
	}
	if ev := r.event("session_view_changed"); ev["revision"] != rev {
		t.Fatalf("view changed %v, want %v", ev, rev)
	}
	focused := func() string {
		v := r.must("session.view", map[string]any{"session_id": sid})
		for _, w := range v["windows"].([]any) {
			w := w.(map[string]any)
			if w["window_id"] == v["active_window_id"] {
				return w["focused_block_id"].(string)
			}
		}
		return ""
	}
	if focused() != b {
		t.Fatal("the split is focused")
	}
	r.must("session.focus_direction", map[string]any{"session_id": sid, "direction": "left"})
	if focused() != a {
		t.Fatal("left to a")
	}
	r.must("session.focus_next_pane", map[string]any{"session_id": sid, "wrap": true})
	if focused() != b {
		t.Fatal("next to b")
	}
	r.must("session.focus_next_pane", map[string]any{"session_id": sid, "wrap": true})
	if focused() != a {
		t.Fatal("wraps to a")
	}
	z := r.must("session.zoom_block", map[string]any{"session_id": sid, "block_id": b})
	if z["zoomed"] != true {
		t.Fatal("zoomed")
	}
	// rexia's bounds spelling.
	fl := r.must("session.float_block", map[string]any{"session_id": sid, "block_id": a, "bounds": []any{0.1, 0.1, 0.5, 0.5}})
	if fl["layer_id"] == nil {
		t.Fatal("floated")
	}
	if _, e := r.call("session.resize_layer", map[string]any{"session_id": sid, "layer_id": fl["layer_id"],
		"bounds": map[string]any{"x": 0.8, "y": 0, "w": 0.5, "h": 0.5}}); e["code"] != "bad_request" {
		t.Fatal("bounds past the edge")
	}
	nw := r.must("session.new_window", map[string]any{"session_id": sid, "layout": shell, "focus": true})
	r.must("session.focus_previous_window", map[string]any{"session_id": sid, "wrap": true})
	v := r.must("session.view", map[string]any{"session_id": sid})
	if v["active_window_id"] != wid {
		t.Fatal("previous window")
	}
	r.must("session.move_block", map[string]any{"session_id": sid, "block_id": nw["block_ids"].([]any)[0], "anchor_block_id": b})
	v = r.must("session.view", map[string]any{"session_id": sid})
	if len(v["windows"].([]any)) != 1 {
		t.Fatal("the emptied window went")
	}
	// block.close names the block it closed, as Rex's reply does; the
	// Rex app fails to read a reply without it.
	extra := r.must("session.new_split", map[string]any{"session_id": sid, "anchor_id": a, "direction": "vertical",
		"side": "after", "layout": shell})["block_ids"].([]any)[0].(string)
	if cl := r.must("block.close", map[string]any{"session_id": sid, "block_id": extra}); cl["block_id"] != extra ||
		cl["revision"] == nil {
		t.Fatalf("block.close reply: %v", cl)
	}
	if _, e := r.call("session.nonsense", map[string]any{"session_id": sid}); e["code"] != "method_not_found" {
		t.Fatal("unknown method")
	}
	if _, e := r.call("session.view", map[string]any{"session_id": "session:nope"}); e["code"] != "session_not_found" {
		t.Fatal("unknown session")
	}
	r.must("session.destroy", map[string]any{"session_id": sid})
	r.event("session_destroyed")
}

func TestProgramStatusOverTheWire(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "all"})
	shell := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{
		"command": []any{"sh", "-c", `sleep 0.2; printf '\033]7501;state=blocked:kind=permission:app=terraform:msg=QXBwbHk/\033\\'; cat`}}}}
	sid := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": shell}}})["session_id"].(string)
	view := r.must("session.attach", map[string]any{"session_id": sid})["view"].(map[string]any)
	block := view["windows"].([]any)[0].(map[string]any)["focused_block_id"].(string)
	var ev map[string]any
	for ev == nil || ev["name"] != "program_status_changed" {
		ev = r.event("block_event")
	}
	rec := ev["payload"].(map[string]any)["record"].(map[string]any)
	if ev["block_id"] != block || ev["creator_name"] != terminalCreator || rec["state"] != "blocked" ||
		rec["kind"] != "permission" || rec["msg"] != "Apply?" || rec["effective_app"] != "terraform" {
		t.Fatalf("event %v", ev)
	}
	if owner, _ := rec["owner"].(map[string]any); owner["name"] != "sh" {
		t.Logf("owner %v", rec["owner"])
	}
	st := r.must("com.superlogical.terminal.program_status", map[string]any{"session_id": sid, "block_id": block, "args": map[string]any{}})
	recs := st["records"].([]any)
	if len(recs) != 1 || recs[0].(map[string]any)["state"] != "blocked" {
		t.Fatalf("records %v", st)
	}
}

type fakeTailnet struct {
	mu      sync.Mutex
	enabled []tailnet.Config
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (f *fakeTailnet) Status() tailnet.Status {
	return tailnet.Status{State: "running", DNSName: "atlantis.ts.net"}
}
func (f *fakeTailnet) Enable(c tailnet.Config, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enabled = append(f.enabled, c)
	return nil
}
func (f *fakeTailnet) Disable(context.Context, bool) error  { return nil }
func (f *fakeTailnet) Login(context.Context) error          { return nil }
func (f *fakeTailnet) Rename(context.Context, string) error { return nil }
func (f *fakeTailnet) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if f.dial == nil {
		return nil, tailnet.ErrOff
	}
	return f.dial(ctx, network, addr)
}

func TestTailscaleAdminIsLocalOnly(t *testing.T) {
	srv, url := start(t)
	ft := &fakeTailnet{}
	srv.SetTailnet(ft)

	// Over TCP (anonymous): refused.
	r := connect(t, url, nil)
	if _, e := r.call("server.tailscale.enable", map[string]any{"hostname": "x", "allow_tailnet_members": false}); e["code"] != "forbidden" {
		t.Fatalf("anonymous enable: %v", e)
	}
	if st := r.must("server.status", map[string]any{}); st["tailscale"].(map[string]any)["state"] != "running" {
		t.Fatalf("status %v", st)
	}

	// Over the Unix socket: allowed.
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
	u.write(map[string]any{"type": "hello", "api_revision": 18, "api_min_revision": 8})
	u.read()
	if who := u.must("server.whoami", map[string]any{}); who["principal"].(map[string]any)["kind"] != "peer" {
		t.Fatalf("whoami %v", who)
	}
	if _, e := u.call("server.tailscale.enable", map[string]any{"hostname": "bad name", "allow_tailnet_members": false}); e["code"] != "bad_request" {
		t.Fatalf("bad hostname: %v", e)
	}
	u.must("server.tailscale.enable", map[string]any{"hostname": "harbour", "allow_tailnet_members": true})
	if len(ft.enabled) != 1 || ft.enabled[0].Hostname != "harbour" || !ft.enabled[0].AllowTailnetMembers {
		t.Fatalf("enabled %+v", ft.enabled)
	}

	// A status change reaches listening clients.
	r.must("session.bootstrap", map[string]any{"event_scope": "all"})
	srv.TailnetChanged(tailnet.Status{State: "needs_login", AuthURL: "https://login.example/x"})
	if ev := r.event("tailscale_status_changed"); ev["state"] != "needs_login" {
		t.Fatalf("event %v", ev)
	}
}

// openBytes opens a rex.data.bytes.v1 stream with a ticket.
func openBytes(t *testing.T, url, ticket string) *websocket.Conn {
	t.Helper()
	c := dial(t, url, "/api/data", bytesProtocol)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageBinary, ticketHello(t, ticket)); err != nil {
		t.Fatal(err)
	}
	_, w, err := c.Read(ctx)
	if err != nil || len(w) != 32 || w[0] != 0x81 || binary.LittleEndian.Uint64(w[24:]) == 0 {
		t.Fatalf("welcome %x %v", w, err)
	}
	return c
}

// closeCode reads until the server closes, and gives its code.
func closeCode(t *testing.T, c *websocket.Conn) (websocket.StatusCode, [][]byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var msgs [][]byte
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			return websocket.CloseStatus(err), msgs
		}
		msgs = append(msgs, data)
	}
}

func send(t *testing.T, c *websocket.Conn, data []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageBinary, data); err != nil {
		t.Fatal(err)
	}
}

func TestByteStreams(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	_, url := start(t)
	r := connect(t, url, nil)
	shell := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"cat"}}}}
	sid := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": shell}}})["session_id"].(string)
	view := r.must("session.attach", map[string]any{"session_id": sid})["view"].(map[string]any)
	block := view["windows"].([]any)[0].(map[string]any)["focused_block_id"].(string)
	tk := r.must("data.connect", map[string]any{"session_id": sid, "block_id": block, "data_ref_id": "terminal"})["ticket"].(string)
	term, _ := openData(t, url, ticketHello(t, tk))
	method := func(name string, args map[string]any) (map[string]any, map[string]any) {
		return r.call("com.superlogical.terminal."+name, map[string]any{"session_id": sid, "block_id": block, "args": args})
	}

	// One file, in two messages: kept, and its path typed into the terminal.
	body := bytes.Repeat([]byte("rex"), 30000) // 90000 bytes
	up, e := method("upload_begin", map[string]any{"ref": "upload:1", "name": "a b.png", "size": len(body)})
	if e != nil {
		t.Fatal(e)
	}
	c := openBytes(t, url, up["ticket"].(string))
	send(t, c, body[:65536])
	send(t, c, body[65536:])
	send(t, c, nil)
	if code, _ := closeCode(t, c); code != websocket.StatusNormalClosure {
		t.Fatalf("upload closed %d", code)
	}
	path := filepath.Join(tmp, fmt.Sprintf("atlantis-%d", os.Getuid()), "uploads", "upload_1", "a b.png")
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("kept %d bytes, %v", len(got), err)
	}
	term.until(t, "'"+path+"' ")

	// A batch: both files arrive, then both paths are typed, in order.
	for i, name := range []string{"one.txt", "two.txt"} {
		up, e := method("upload_begin", map[string]any{"ref": "upload:b" + name, "name": name, "size": 3, "batch": "B", "count": 2, "index": 1 - i})
		if e != nil {
			t.Fatal(e)
		}
		c := openBytes(t, url, up["ticket"].(string))
		send(t, c, []byte("abc"))
		send(t, c, nil)
		defer func() {
			if code, _ := closeCode(t, c); code != websocket.StatusNormalClosure {
				t.Errorf("batch file closed %d", code)
			}
		}()
	}
	dir := filepath.Join(tmp, fmt.Sprintf("atlantis-%d", os.Getuid()), "uploads", "batch_B")
	term.until(t, dir+"/two.txt "+dir+"/one.txt ")

	// A short file fails its batch: nothing typed, nothing kept.
	var conns []*websocket.Conn
	for i := 0; i < 2; i++ {
		up, _ := method("upload_begin", map[string]any{"ref": fmt.Sprint("upload:c", i), "name": fmt.Sprint("c", i), "size": 10, "batch": "C", "count": 2, "index": i})
		conns = append(conns, openBytes(t, url, up["ticket"].(string)))
	}
	send(t, conns[0], []byte("0123456789"))
	send(t, conns[0], nil)
	send(t, conns[1], []byte("short"))
	send(t, conns[1], nil)
	for _, c := range conns {
		if code, _ := closeCode(t, c); code == websocket.StatusNormalClosure {
			t.Fatal("a failed batch closed 1000")
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "batch_C")); !os.IsNotExist(err) {
		t.Fatalf("failed batch kept: %v", err)
	}
	// (Its paths would end in batch_C/c0; "c0" alone is in some
	// temporary paths, as macOS's.)
	if bytes.Contains(term.got, []byte("batch_C")) {
		t.Fatal("a failed batch typed something")
	}

	// Names are checked.
	for _, bad := range []string{"", "..", "a/b", `a\b`} {
		if _, e := method("upload_begin", map[string]any{"ref": "upload:x", "name": bad, "size": 1}); e["code"] != "bad_request" {
			t.Fatalf("name %q: %v", bad, e)
		}
	}

	// Download: the file in messages of at most 64 KiB, then 1000.
	src := filepath.Join(tmp, "report.bin")
	data := bytes.Repeat([]byte{7}, 150000)
	os.WriteFile(src, data, 0o600)
	down, e := method("download_begin", map[string]any{"path": src, "ref": "download:1"})
	if e != nil || down["name"] != "report.bin" {
		t.Fatalf("download_begin %v %v", down, e)
	}
	c = openBytes(t, url, down["ticket"].(string))
	code, msgs := closeCode(t, c)
	if code != websocket.StatusNormalClosure || len(msgs) != 3 || !bytes.Equal(bytes.Join(msgs, nil), data) {
		t.Fatalf("download closed %d with %d messages", code, len(msgs))
	}
	// The fields Rex's reply has; and a client with the current copy gets
	// not_modified, without a ticket, until the file changes.
	if down["path"] != src || down["size"] != float64(len(data)) || down["modified_at"] == nil || down["version"] == nil {
		t.Fatalf("download_begin reply: %v", down)
	}
	same, _ := method("download_begin", map[string]any{"path": src, "ref": "download:2", "if_none_match": down["version"]})
	if same["not_modified"] != true || same["ticket"] != nil || same["path"] != src || same["modified_at"] == nil {
		t.Fatalf("unchanged file: %v", same)
	}
	os.WriteFile(src, append(data, 1), 0o600)
	changed, _ := method("download_begin", map[string]any{"path": src, "ref": "download:3", "if_none_match": down["version"]})
	if changed["not_modified"] != nil || changed["ticket"] == nil || changed["version"] == down["version"] {
		t.Fatalf("changed file: %v", changed)
	}
	if _, e := method("download_begin", map[string]any{"path": filepath.Join(tmp, "nope"), "ref": "download:4"}); e["code"] != "not_found" {
		t.Fatalf("missing file: %v", e)
	}
	if _, e := method("download_begin", map[string]any{"path": tmp, "ref": "download:5"}); e["code"] != "bad_request" {
		t.Fatalf("a directory: %v", e)
	}
	// A byte-stream ticket doesn't open a terminal stream.
	down, _ = method("download_begin", map[string]any{"path": src, "ref": "download:6"})
	if _, reply := openData(t, url, ticketHello(t, down["ticket"].(string))); reply[0] != 0x82 {
		t.Fatalf("terminal protocol took a download ticket: %x", reply)
	}
}

// serving sends a request and answers server calls (prompts, performs) with
// answer until its response arrives.
func (r *rex) serving(method string, payload map[string]any, answer func(kind string, p map[string]any) map[string]any) (map[string]any, map[string]any) {
	r.t.Helper()
	r.next++
	id := fmt.Sprint(r.next)
	r.write(map[string]any{"type": "request", "id": id, "method": method, "payload": payload})
	for {
		m := r.read()
		if m["type"] == "response" && m["id"] == id {
			p, _ := m["payload"].(map[string]any)
			e, _ := m["error"].(map[string]any)
			return p, e
		}
		if m["type"] != "event" {
			continue
		}
		ev := m["payload"].(map[string]any)
		kind, _ := ev["type"].(string)
		p, _ := ev["payload"].(map[string]any)
		if kind == "client_prompt_requested" || kind == "client_perform_requested" {
			reply := answer(kind, p)
			reply["call_id"] = p["call_id"]
			r.next++
			r.write(map[string]any{"type": "request", "id": fmt.Sprint(r.next), "method": "client.reply", "payload": reply})
			continue
		}
		r.events = append(r.events, m)
	}
}

const testConfig = `
rex.mode('resize', {exclusive = true})
rex.host{label = 'Build', endpoints = {'build.example.ts.net'}}
rex.action{name = 'greet', title = 'Greet', run = function(ctx, args)
  local sessions = rex.call('session.list', {})
  local name, why = rex.ui.input{title = 'Your name?'}
  if not name then return {reason = why} end
  local copied = rex.perform('client.copy', {what = 'x'})
  return {answer = name, sessions = #sessions.sessions, session = ctx.session_id, block = ctx.block_id,
          origin = ctx.origin, copied = copied, arg = args.n}
end}
rex.action{name = 'fails', title = 'Fails', run = function() error('it broke') end}
rex.bind('ctrl+shift+g', 'greet', {n = 1})
rex.bind('ctrl+shift+u', 'no.such.action')
rex.unbind('ctrl+shift+t')
`

// A client.action's reply names the client's client.action or client.key
// before it (ordered_after), whatever became of that one; other methods
// and other clients don't count. Refusals are in Rex's words.
func TestActionOrderedAfter(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "init.lua")
	os.WriteFile(cfg, []byte("rex.action{name = 'ok', title = 'OK', run = function() return 1 end}"), 0o600)
	_, url := startWith(t, Options{ConfigPath: cfg, StateDir: dir})
	a, b := connect(t, url, nil), connect(t, url, nil)
	steps := []struct {
		c       *rex
		method  string
		payload map[string]any
		after   any    // ordered_after, if it succeeds
		refusal string // the error's message otherwise
	}{
		{a, "client.action", map[string]any{"action": "ok"}, nil, ""},                            // 1
		{a, "server.status", map[string]any{}, nil, ""},                                          // 2
		{a, "client.action", map[string]any{"action": "ok"}, "1", ""},                            // 3
		{a, "client.action", map[string]any{}, nil, "client action request: action is required"}, // 4
		{a, "client.action", map[string]any{"action": "ok"}, "4", ""},                            // 5
		{a, "client.action", map[string]any{"action": 5}, nil, "client action request: decoding client.action input: json: cannot unmarshal number into Go struct field ClientActionInput.action of type string"}, // 6
		{a, "client.action", map[string]any{"action": "ok", "origin": "script"}, nil, `client action request: origin "script" is reserved for actions called with rex.invoke`},                                    // 7
		{a, "client.action", map[string]any{"action": "ok", "args": 5}, nil, "client action request: args must be a JSON object"},                                                                                 // 8
		{b, "client.action", map[string]any{"action": "ok", "bogus": 1}, nil, ""},                                                                                                                                 // b's first
		{a, "client.action", map[string]any{"action": "ok"}, "8", ""},
	}
	for i, st := range steps {
		p, e := st.c.call(st.method, st.payload)
		switch {
		case st.refusal != "":
			if e["message"] != st.refusal {
				t.Errorf("%d: %v", i+1, e)
			}
		case e != nil:
			t.Errorf("%d: %v", i+1, e)
		case st.method == "client.action" && p["ordered_after"] != st.after:
			t.Errorf("%d: ordered_after %v, want %v", i+1, p["ordered_after"], st.after)
		}
	}
}

// client.action's refusals, in Rex's words (Rex 1.0.2, measured).
func TestActionNotFound(t *testing.T) {
	_, url := start(t)
	c := connect(t, url, nil)
	for name, want := range map[string]string{
		"nosuch":                          `the configuration file defines no action "nosuch"`,
		"terminal.nope":                   `the server cannot perform "terminal.nope" because no block type is named "terminal" (client actions are performed by the client)`,
		"pane.zoom":                       `the server cannot perform "pane.zoom" because no block type is named "pane" (client actions are performed by the client)`,
		"com.superlogical.terminal.nope":  `block type "com.superlogical.terminal" has no action or method named "nope"`,
		"com.superlogical.terminal.write": `client action request: session_id is required for block action "com.superlogical.terminal.write"`,
	} {
		if _, e := c.call("client.action", map[string]any{"action": name}); e["message"] != want {
			t.Errorf("%s: %v", name, e)
		}
	}
}

func TestKeymapAndActions(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "init.lua")
	os.WriteFile(cfgPath, []byte(testConfig), 0o600)
	srv, url := startWith(t, Options{ConfigPath: cfgPath, StateDir: dir})
	ui := connect(t, url, nil)
	ui.must("session.bootstrap", map[string]any{"event_scope": "all"})

	// The keymap: client defaults, then init.lua, later first.
	km := ui.must("client.keymap", map[string]any{
		"actions": []any{map[string]any{"name": "client.copy", "kind": "client"}, map[string]any{"name": "client.tab.new", "kind": "client"},
			map[string]any{"name": "client.tab.goto", "kind": "client", "args": map[string]any{"type": "object",
				"properties": map[string]any{"index": map[string]any{"type": "integer"}}, "required": []any{"index"},
				"additionalProperties": false}}},
		"defaults": []any{map[string]any{"name": "rexia", "bindings": []any{
			map[string]any{"keys": []any{"ctrl+shift+t"}, "action": "client.tab.new"},
			map[string]any{"keys": []any{"ctrl+shift+c"}, "action": "client.copy"},
		}, "modes": []any{map[string]any{"name": "copy", "exclusive": true}}}},
		"overrides": []any{map[string]any{"name": "user", "bindings": []any{
			map[string]any{"keys": []any{"ctrl+shift+c"}, "action": "client.tab.new"}}}},
	})
	var got []string
	for _, b := range km["bindings"].([]any) {
		bo := b.(map[string]any)
		got = append(got, fmt.Sprint(bo["keys"], "=", bo["action"], "@", bo["source"]))
	}
	want := []string{"[ctrl+shift+c]=client.tab.new@user", "[ctrl+shift+u]=no.such.action@init.lua",
		"[ctrl+shift+g]=greet@init.lua", "[ctrl+shift+c]=client.copy@rexia"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("bindings\n got %v\nwant %v", got, want)
	}
	if len(km["modes"].([]any)) != 2 {
		t.Fatalf("modes %v", km["modes"])
	}
	// The configured actions, then every block method, as Rex lists them:
	// two with a title (for a palette), the rest with their arguments.
	var names []string
	byName := map[string]map[string]any{}
	for _, a := range km["actions"].([]any) {
		ao := a.(map[string]any)
		names = append(names, ao["name"].(string))
		byName[ao["name"].(string)] = ao
	}
	if strings.Join(names[:2], " ") != "greet fails" || !slices.IsSorted(names[2:]) {
		t.Fatalf("actions %v", names)
	}
	for _, n := range []string{"clear", "reset", "pwd", "write", "format"} {
		if a := byName["com.superlogical.terminal."+n]; a == nil || a["kind"] != "block" {
			t.Fatalf("block action %s: %v", n, a)
		}
	}
	if a := byName["com.superlogical.terminal.clear"]; a["title"] != "Clear Terminal" || a["category"] != "Pane" || a["args"] != nil {
		t.Fatalf("clear %v", a)
	}
	if a := byName["com.superlogical.terminal.write"]; a["title"] != nil || a["args"] == nil || a["description"] == nil {
		t.Fatalf("write %v", a)
	}
	if a := byName["greet"]; a["category"] != "Actions" {
		t.Fatalf("a configured action's category: %v", a["category"])
	}
	diags := fmt.Sprint(km["diagnostics"])
	if !strings.Contains(diags, "unknown action no.such.action") || strings.Contains(diags, "greet") {
		t.Fatalf("diagnostics %v", diags)
	}
	if cfg := km["config"].(map[string]any); cfg["hash"] == "" || cfg["path"] != cfgPath {
		t.Fatalf("config %v", cfg)
	}

	// A Lua action: calls the API, prompts, and performs a client action.
	shell := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"cat"}}}}
	sid := ui.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": shell}}})["session_id"].(string)
	var asked []string
	res, e := ui.serving("client.action", map[string]any{"action": "greet", "origin": "key", "session_id": sid, "args": map[string]any{"n": 1}},
		func(kind string, p map[string]any) map[string]any {
			if kind == "client_prompt_requested" {
				asked = append(asked, p["prompt"].(map[string]any)["title"].(string))
				return map[string]any{"result": map[string]any{"text": "Ann"}}
			}
			asked = append(asked, p["action"].(string))
			return map[string]any{"result": "copied " + p["args"].(map[string]any)["what"].(string)}
		})
	if e != nil {
		t.Fatal(e)
	}
	r := res["result"].(map[string]any)
	if r["answer"] != "Ann" || r["sessions"] != 1.0 || r["session"] != sid || r["block"] == nil || r["origin"] != "key" ||
		r["copied"] != "copied x" || r["arg"] != 1.0 || strings.Join(asked, ",") != "Your name?,client.copy" {
		t.Fatalf("result %v, asked %v", r, asked)
	}
	// Cancelled.
	res, _ = ui.serving("client.action", map[string]any{"action": "greet"}, func(kind string, p map[string]any) map[string]any {
		if kind == "client_prompt_requested" {
			return map[string]any{"result": map[string]any{"cancelled": true}}
		}
		return map[string]any{"result": nil}
	})
	if res["result"].(map[string]any)["reason"] != "cancelled" {
		t.Fatalf("cancelled: %v", res)
	}
	if _, e := ui.call("client.action", map[string]any{"action": "fails"}); e["code"] != "internal" || !strings.HasPrefix(e["message"].(string), "init.lua:12: it broke") {
		t.Fatalf("fails: %v", e)
	}
	if _, e := ui.call("client.action", map[string]any{"action": "nope"}); e["code"] != "not_found" {
		t.Fatalf("unknown: %v", e)
	}
	if _, e := ui.call("client.action", map[string]any{"action": "com.superlogical.terminal.clear", "session_id": sid}); e != nil {
		t.Fatalf("clear: %v", e)
	}
	// Any block method runs as an action, on the session's focused block,
	// its arguments checked as Rex checks them.
	if r, e := ui.call("client.action", map[string]any{"action": "com.superlogical.terminal.title", "session_id": sid}); e != nil || r["result"] == nil {
		t.Fatalf("title: %v %v", r, e)
	}
	if r, e := ui.call("client.action", map[string]any{"action": "com.superlogical.terminal.write", "session_id": sid,
		"args": map[string]any{"data": "x"}}); e != nil || r["result"].(map[string]any)["bytes_written"] != 1.0 {
		t.Fatalf("write: %v %v", r, e)
	}
	if _, e := ui.call("client.action", map[string]any{"action": "com.superlogical.terminal.write", "session_id": sid}); e["code"] != "bad_request" ||
		!strings.Contains(e["message"].(string), `required: missing properties: ["data"]`) {
		t.Fatalf("write without data: %v", e)
	}

	// An old client can't be prompted.
	old := connect(t, url, map[string]any{"api_revision": 14, "api_min_revision": 8})
	if _, e := old.call("client.action", map[string]any{"action": "greet"}); e["code"] != "internal" || !strings.Contains(e["message"].(string), "not_supported") {
		t.Fatalf("old client prompt: %v", e)
	}

	// client.perform from another client reaches the UI client.
	cli := connect(t, url, nil)
	done := make(chan map[string]any, 1)
	go func() {
		p, e := cli.call("client.perform", map[string]any{"client_id": ui.welcome["client"].(map[string]any)["id"],
			"action": "client.tab.new", "args": map[string]any{"cwd": "/"}})
		if e != nil {
			p = e
		}
		done <- p
	}()
	var perf map[string]any
	for perf == nil {
		m := ui.read()
		if m["type"] == "event" && m["payload"].(map[string]any)["type"] == "client_perform_requested" {
			perf = m["payload"].(map[string]any)["payload"].(map[string]any)
		}
	}
	if perf["action"] != "client.tab.new" || perf["requester"].(map[string]any)["client_id"] != cli.welcome["client"].(map[string]any)["id"] {
		t.Fatalf("perform event %v", perf)
	}
	if _, e := ui.call("client.reply", map[string]any{"call_id": perf["call_id"], "result": map[string]any{"ok": true}}); e != nil {
		t.Fatal(e)
	}
	if p := <-done; p["performed_by"] != ui.welcome["client"].(map[string]any)["id"] || p["result"].(map[string]any)["ok"] != true {
		t.Fatalf("perform result %v", p)
	}
	if _, e := cli.call("client.perform", map[string]any{"client_id": ui.welcome["client"].(map[string]any)["id"],
		"action": "client.unknown"}); e["code"] != "not_supported" {
		t.Fatalf("undeclared action: %v", e)
	}
	// Arguments are checked against the schema the client declared, with
	// Rex's messages; it never hears of bad ones.
	for args, want := range map[string]string{
		`{}`:                   `arguments for "client.tab.goto": missing required property "index"`,
		`{"index":"x"}`:        `arguments for "client.tab.goto": "index" must be integer, not string`,
		`{"index":1.5}`:        `arguments for "client.tab.goto": "index" must be integer, not number`,
		`{"index":1,"x":true}`: `arguments for "client.tab.goto": unknown property "x"`,
	} {
		var a map[string]any
		json.Unmarshal([]byte(args), &a)
		if _, e := cli.call("client.perform", map[string]any{"client_id": ui.welcome["client"].(map[string]any)["id"],
			"action": "client.tab.goto", "args": a}); e["code"] != "bad_request" || e["message"] != want {
			t.Errorf("goto %s: %v", args, e)
		}
	}
	listed := false
	for _, c := range ui.must("client.list", map[string]any{})["clients"].([]any) {
		acts, _ := asObj(c)["actions"].([]any)
		for _, a := range acts {
			listed = listed || str(asObj(a), "name") == "client.tab.goto" && asObj(a)["args"] != nil
		}
	}
	if !listed {
		t.Error("client.list doesn't show client.tab.goto's arguments")
	}
	if _, e := ui.call("client.reply", map[string]any{"call_id": "call:nope", "result": 1}); e["code"] != "not_found" {
		t.Fatalf("stray reply: %v", e)
	}

	// Hosts: configured, added, edited, removed.
	hosts := ui.must("hosts.list", map[string]any{})["hosts"].([]any)
	if len(hosts) != 1 || hosts[0].(map[string]any)["source"] != "config" {
		t.Fatalf("hosts %v", hosts)
	}
	cfgHost := hosts[0].(map[string]any)["id"].(string)
	added := ui.must("hosts.put", map[string]any{"host": map[string]any{"label": "Laptop", "endpoints": []any{"ssh://me@laptop"}}})["host"].(map[string]any)
	ui.event("hosts_changed")
	ui.must("hosts.put", map[string]any{"host": map[string]any{"id": cfgHost, "label": "Build box", "endpoints": []any{"build"}}})
	ui.must("hosts.remove", map[string]any{"id": added["id"]})
	hosts = ui.must("hosts.list", map[string]any{})["hosts"].([]any)
	if len(hosts) != 1 || hosts[0].(map[string]any)["label"] != "Build box" {
		t.Fatalf("hosts %v", hosts)
	}
	ui.must("hosts.remove", map[string]any{"id": cfgHost})
	if hosts = ui.must("hosts.list", map[string]any{})["hosts"].([]any); len(hosts) != 0 {
		t.Fatalf("removed config host shown: %v", hosts)
	}

	// Reloading: refused over TCP; a broken file keeps the old one.
	if _, e := ui.call("server.config_reload", map[string]any{}); e["code"] != "forbidden" {
		t.Fatalf("reload over TCP: %v", e)
	}
	os.WriteFile(cfgPath, []byte("rex.action{"), 0o600)
	if r := srv.ReloadConfig(); len(r["diagnostics"].([]any)) != 1 {
		t.Fatalf("broken reload %v", r)
	}
	broken := ui.event("keymap_changed")
	if broken["hash"] == km["config"].(map[string]any)["hash"] {
		t.Fatal("a failed reload should change the hash")
	}
	if d := fmt.Sprint(ui.must("client.keymap", map[string]any{})["diagnostics"]); !strings.Contains(d, "syntax error") {
		t.Fatalf("the load error isn't reported: %v", d)
	}
	if _, e := ui.call("client.action", map[string]any{"action": "fails"}); e["code"] != "internal" {
		t.Fatal("the previous configuration should stay")
	}
	os.WriteFile(cfgPath, []byte("rex.bind('ctrl+x', 'client.copy')"), 0o600)
	srv.ReloadConfig()
	if ev := ui.event("keymap_changed"); ev["hash"] == broken["hash"] {
		t.Fatalf("keymap_changed %v", ev)
	}
	if _, e := ui.call("client.action", map[string]any{"action": "fails"}); e["code"] != "not_found" {
		t.Fatalf("after reload: %v", e)
	}
}

func TestSessionsSurviveARestart(t *testing.T) {
	state := t.TempDir()
	work := filepath.Join(realTempDir(t), "proj")
	os.Mkdir(work, 0o700)
	srv, url := startWith(t, Options{StateDir: state, Persist: true})
	r := connect(t, url, nil)
	shellIn := func(dir string) map[string]any {
		return map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"cwd": dir, "shell": "/bin/sh"}}}
	}
	sid := r.must("session.create", map[string]any{"label": "work", "initial_windows": []any{map[string]any{"layout": shellIn(work), "label": "main"}}})["session_id"].(string)
	view := r.must("session.attach", map[string]any{"session_id": sid})["view"].(map[string]any)
	win := view["windows"].([]any)[0].(map[string]any)
	first := win["focused_block_id"].(string)
	r.must("session.new_split", map[string]any{"session_id": sid, "window_id": win["window_id"],
		"direction": "horizontal", "side": "after", "ratio": 0.3, "layout": shellIn("/")})
	tk := r.must("data.connect", map[string]any{"session_id": sid, "block_id": first, "data_ref_id": "terminal"})["ticket"].(string)
	st, _ := openData(t, url, ticketHello(t, tk))
	typeText(r, sid, first, "echo marker 42\r")
	st.until(t, "marker 42\r\n")
	before := r.must("session.attach", map[string]any{"session_id": sid})["view"].(map[string]any)

	// server.stop is for the local socket only.
	if _, e := r.call("server.stop", map[string]any{}); e["code"] != "forbidden" {
		t.Fatalf("stop over TCP: %v", e)
	}
	srv.Close() // saves, scrollback too
	if _, err := os.Stat(filepath.Join(state, "sessions.json")); err != nil {
		t.Fatal(err)
	}

	srv2, url2 := startWith(t, Options{StateDir: state, Persist: true})
	srv2.SetHostID(srv.hostID) // as main does, from the state directory
	if n, err := srv2.RestoreSessions(); err != nil || n != 1 {
		t.Fatalf("restored %d: %v", n, err)
	}
	r2 := connect(t, url2, nil)
	list := r2.must("session.list", map[string]any{})["sessions"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["session_id"] != sid || list[0].(map[string]any)["label"] != "work" {
		t.Fatalf("sessions %v", list)
	}
	after := r2.must("session.attach", map[string]any{"session_id": sid})["view"].(map[string]any)
	// Owners are clients, which don't outlast the server.
	strip := func(v map[string]any) string {
		b, _ := json.Marshal(v["windows"])
		return regexp.MustCompile(`,"owner":"[^"]*"`).ReplaceAllString(string(b), "")
	}
	if strip(before) != strip(after) {
		t.Fatalf("layout changed:\n%s\n%s", strip(before), strip(after))
	}
	// Above every revision from before the restart, so a client's old view
	// compares as older (Rex's app checks).
	if b, a := before["revision"].(float64), after["revision"].(float64); a <= b {
		t.Fatalf("restored revision %v, not above %v", a, b)
	}
	// The old scrollback, a marker, then a new shell in the same directory.
	tk = r2.must("data.connect", map[string]any{"session_id": sid, "block_id": first, "data_ref_id": "terminal"})["ticket"].(string)
	st2, _ := openData(t, url2, ticketHello(t, tk))
	typeText(r2, sid, first, "pwd\r")
	st2.until(t, work+"\r\n")
	screen := r2.must("com.superlogical.terminal.format", map[string]any{"session_id": sid, "block_id": first,
		"args": map[string]any{"format": "plain", "trim": true, "unwrap": true}})["content"].(string)
	m, re, p := strings.Index(screen, "marker 42"), strings.Index(screen, "restored: the server restarted"), strings.LastIndex(screen, work)
	if m < 0 || re < m || p < re {
		t.Fatalf("screen after the restart:\n%s", screen)
	}

	// The file keeps up with changes.
	r2.must("session.set_label", map[string]any{"session_id": sid, "label": "renamed"})
	srv2.mu.Lock()
	err := srv2.writeSavedLocked(srv2.snapshotLocked(false))
	srv2.mu.Unlock()
	data, _ := os.ReadFile(filepath.Join(state, "sessions.json"))
	if err != nil || !strings.Contains(string(data), `"label":"renamed"`) {
		t.Fatalf("saved %s: %v", data, err)
	}
}

// The catalogue lists only what is implemented: no method in it is
// method_not_found, nor any of its terminal methods.
func TestHelpCatalogue(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	cat := r.must("help.all", map[string]any{})
	methods, _ := cat["methods"].([]any)
	if len(methods) < 60 {
		t.Fatalf("%d methods", len(methods))
	}
	created := r.must("session.create", map[string]any{"label": "help"})
	sid := created["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)
	skip := map[string]bool{"session.destroy": true, "server.stop": true, "session.detach": true,
		"client.perform": true, "data.connect": true}
	for _, raw := range methods {
		m := raw.(map[string]any)
		name := m["name"].(string)
		if m["input_schema"] == nil || m["description"] == nil {
			t.Errorf("%s: no schema or description", name)
		}
		if skip[name] {
			continue
		}
		// Arguments that are no use, but enough to reach the method.
		_, e := r.call(name, map[string]any{"session_id": sid, "block_id": "block:none"})
		if e["code"] == "method_not_found" {
			t.Errorf("%s is catalogued but not implemented: %v", name, e)
		}
	}
	types := cat["block_types"].([]any)
	for _, raw := range types[0].(map[string]any)["methods"].([]any) {
		m := raw.(map[string]any)
		method := m["invoke"].(map[string]any)["method"].(string)
		_, e := r.call(method, map[string]any{"session_id": sid, "block_id": block, "args": map[string]any{"bogus": 1}})
		if e["code"] == "method_not_found" {
			t.Errorf("%s is catalogued but not implemented", method)
		}
	}
	resp, err := http.Get(strings.Replace(url, "ws", "http", 1) + "/api/help")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var served map[string]any
	if json.NewDecoder(resp.Body).Decode(&served) != nil || len(served["methods"].([]any)) != len(methods) {
		t.Fatal("/api/help")
	}
}

// Clients listening to everything hear others join, change and leave;
// command lines aren't announced.
func TestClientEvents(t *testing.T) {
	_, url := start(t)
	watcher := connect(t, url, nil)
	watcher.must("session.attach_all", map[string]any{"event_scope": "all"})
	app := connect(t, url, nil)
	appID := app.welcome["client"].(map[string]any)["id"]
	if c := watcher.event("client_joined")["client"].(map[string]any); c["client_id"] != appID {
		t.Fatalf("joined %v", c)
	}
	app.must("client.set_label", map[string]any{"label": "laptop"})
	if c := watcher.event("client_changed")["client"].(map[string]any); c["info"].(map[string]any)["label"] != "laptop" {
		t.Fatalf("changed %v", c)
	}
	cli := dial(t, url, "/api/control", controlProtocol)
	r := &rex{t: t, conn: cli}
	r.write(map[string]any{"type": "hello", "api_revision": 18, "api_min_revision": 8,
		"client": map[string]any{"name": "atlantis", "kind": "cli"}})
	cliID := r.read()["client"].(map[string]any)["id"]
	// A command line comes and goes as any client does, as on Rex.
	if c := watcher.event("client_joined")["client"].(map[string]any); c["client_id"] != cliID {
		t.Fatalf("joined %v", c)
	}
	r.must("session.list", map[string]any{})
	cli.Close(websocket.StatusNormalClosure, "")
	if e := watcher.event("client_left"); e["client_id"] != cliID {
		t.Fatalf("left %v", e)
	}
	// The app's connection is lost, and it may come back: as on Rex, that is
	// told only to the sessions it is attached to; client.list shows it.
	app.conn.Close(websocket.StatusNormalClosure, "")
	deadline := time.Now().Add(3 * time.Second)
	for {
		var state any
		for _, raw := range watcher.must("client.list", map[string]any{})["clients"].([]any) {
			if c := raw.(map[string]any); c["client_id"] == appID {
				state = c["connection_state"]
			}
		}
		if state == "lost" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the app is %v, not lost", state)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, m := range watcher.events {
		if p := m["payload"].(map[string]any); p["type"] == "client_changed" || p["type"] == "client_left" {
			t.Fatalf("the lost app announced: %v", m)
		}
	}
}

// API revision 25: a trusted record's command is the one the rule builds
// (the report's command part, then the flags the rule keeps from the
// process), and reported_command the report; the event has no commands,
// and a reload that changes a record's command says rules_changed.
func TestProgramResumeBuiltCommand(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("no sha256sum")
	}
	state, dir := t.TempDir(), realTempDir(t)
	script := filepath.Join(dir, "resumer")
	// It reports flags it wasn't started with: they don't count.
	os.WriteFile(script, []byte(`#!/bin/sh
b() { printf '%s' "$1" | base64 | tr -d '\n'; }
body="pid=$$:time=$(date +%s):argv=$(b "$0"),$(b "$1"),$(b --drop),$(b --reported-only):cwd=$(b "$PWD")"
mac=$(printf '%s' "$body:$OSC7577_TOKEN" | sha256sum | cut -c1-64)
printf '\033]7577;%s:mac=%s\033\\' "$body" "$mac"
sleep 60
`), 0o755)
	cfg := filepath.Join(state, "init.lua")
	rule := func(keep string) string {
		return fmt.Sprintf(`rex.set("resume.trust.resumer", { command = { %q, "first" }, flags = { ["--keep"] = %q, ["--drop"] = "drop" } })`, script, keep)
	}
	os.WriteFile(cfg, []byte(rule("keep")), 0o644)
	srv, url := startWith(t, Options{StateDir: state, ProgramResume: true, ConfigPath: cfg})
	r := connect(t, url, nil)
	run := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"cwd": "/tmp",
		"command": []any{script, "first", "--keep", "--drop"}}}}
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": run}}})
	sid := created["session_id"].(string)
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	ev := r.event("block_event")
	for ev["name"] != "program_resume_changed" {
		ev = r.event("block_event")
	}
	p := ev["payload"].(map[string]any)
	recs, _ := p["records"].([]any)
	if p["reason"] != "report" || len(recs) != 1 || strings.Contains(fmt.Sprint(p), "--drop") {
		t.Fatalf("the event: %v", p)
	}
	if rec := recs[0].(map[string]any); rec["trusted"] != true || rec["rule"] != "resumer" || rec["command"] != nil {
		t.Fatalf("the event's record: %v", rec)
	}
	get := func(r *rex) map[string]any {
		recs := r.must("com.superlogical.terminal.program_resume_records", map[string]any{"session_id": sid,
			"block_id": block})["records"].([]any)
		if len(recs) != 1 {
			t.Fatalf("records: %v", recs)
		}
		return recs[0].(map[string]any)
	}
	rec := get(r)
	if fmt.Sprint(rec["command"]) != fmt.Sprint([]any{script, "first", "--keep"}) ||
		fmt.Sprint(rec["reported_command"]) != fmt.Sprint([]any{script, "first", "--drop", "--reported-only"}) {
		t.Fatalf("built command: %v", rec)
	}
	// A client from before revision 25 sees the built command only.
	old := connect(t, url, map[string]any{"api_revision": 24, "api_min_revision": 8})
	old.must("session.attach", map[string]any{"session_id": sid})
	if rec := get(old); fmt.Sprint(rec["command"]) != fmt.Sprint([]any{script, "first", "--keep"}) || rec["reported_command"] != nil {
		t.Fatalf("revision 24: %v", rec)
	}
	// A reload that changes only the command a restart runs.
	os.WriteFile(cfg, []byte(rule("drop")), 0o644)
	srv.ReloadConfig()
	ev = r.event("block_event")
	for ev["name"] != "program_resume_changed" {
		ev = r.event("block_event")
	}
	if p := ev["payload"].(map[string]any); p["reason"] != "rules_changed" {
		t.Fatalf("after the reload: %v", p)
	}
	if rec := get(r); fmt.Sprint(rec["command"]) != fmt.Sprint([]any{script, "first"}) {
		t.Fatalf("rebuilt: %v", rec)
	}
	// One that changes nothing says nothing.
	srv.ReloadConfig()
	r.must("session.list", map[string]any{})
	for _, m := range r.events {
		if strings.Contains(fmt.Sprint(m), "rules_changed") {
			t.Fatalf("an event for an unchanged verdict: %v", m)
		}
	}
}

// A program says how to start it again (OSC 7577); after a restart it is.
func TestProgramResumeAcrossARestart(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("no sha256sum")
	}
	state, dir := t.TempDir(), realTempDir(t)
	script := filepath.Join(dir, "resumer")
	os.WriteFile(script, []byte(`#!/bin/sh
b() { printf '%s' "$1" | base64 | tr -d '\n'; }
body="pid=$$:time=$(date +%s):argv=$(b "$0"),$(b "$1"):cwd=$(b "$PWD")"
mac=$(printf '%s' "$body:$OSC7577_TOKEN" | sha256sum | cut -c1-64)
printf '\033]7577;%s:mac=%s\033\\' "$body" "$mac"
echo "resumer $1 running KEPT=$KEPT GONE=$GONE"
sleep 60
`), 0o755)
	// A rule that trusts it (a script that went on to exec another program
	// wouldn't be: the process that reported has to be the program), and
	// keeps KEPT from its environment (API revision 31).
	cfg := filepath.Join(state, "init.lua")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`rex.set("resume.trust.resumer", { command = { %q, { "first", "prompt" } }, env = { KEPT = "keep", GONE = "drop" } })`, script)), 0o644)
	envBin, err := exec.LookPath("env")
	if err != nil {
		t.Skip("no env")
	}
	// A stand-in for atlantis _resume: says what it was given.
	helper := []string{"/bin/sh", "-c", `echo "helper: $(cat "$0")"`}
	opts := Options{StateDir: state, Persist: true, ProgramResume: true, ResumeHelper: helper, ConfigPath: cfg}
	srv, url := startWith(t, opts)
	r := connect(t, url, nil)
	shell := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"cwd": dir, "shell": "/bin/sh"}}}
	first := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"cwd": "/tmp",
		"command": []any{envBin, "KEPT=k2", "GONE=g2", script, "first"}}}}
	other := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"cwd": "/tmp",
		"command": []any{script, "other"}}}}
	sid := r.must("session.create", map[string]any{"label": "resume", "initial_windows": []any{
		map[string]any{"layout": shell}, map[string]any{"layout": first}, map[string]any{"layout": other}}})["session_id"].(string)
	view := r.must("session.attach", map[string]any{"session_id": sid})["view"].(map[string]any)
	windows := view["windows"].([]any)
	shellBlock := windows[0].(map[string]any)["focused_block_id"].(string)
	firstBlock := windows[1].(map[string]any)["focused_block_id"].(string)
	otherBlock := windows[2].(map[string]any)["focused_block_id"].(string)
	typeText(r, sid, shellBlock, "KEPT=k1 GONE=g1 "+script+" prompt\r")
	screen := func(r *rex, block string) string {
		return r.must("com.superlogical.terminal.format", map[string]any{"session_id": sid, "block_id": block,
			"args": map[string]any{"format": "plain", "trim": true, "unwrap": true}})["content"].(string)
	}
	records := func(block string) []any {
		recs, _ := r.must("com.superlogical.terminal.program_resume", map[string]any{"session_id": sid,
			"block_id": block})["records"].([]any)
		return recs
	}
	deadline := time.Now().Add(5 * time.Second)
	for (len(records(shellBlock)) == 0 || len(records(firstBlock)) == 0) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if rec := records(firstBlock); len(rec) != 1 || rec[0].(map[string]any)["first"] != true {
		t.Fatalf("the first process's record: %v", rec)
	}
	if rec := records(shellBlock); len(rec) != 1 || rec[0].(map[string]any)["first"] == true {
		t.Fatalf("the shell's program's record: %v (%s)", rec, screen(r, shellBlock))
	}
	// As Rex describes them.
	recs := r.must("com.superlogical.terminal.program_resume_records", map[string]any{"session_id": sid,
		"block_id": firstBlock})["records"].([]any)
	if len(recs) != 1 {
		t.Fatalf("program_resume_records: %v", recs)
	}
	rec := recs[0].(map[string]any)
	owner, _ := rec["owner"].(map[string]any)
	when, _ := time.Parse(time.RFC3339, fmt.Sprint(rec["reported_at"]))
	tmp, _ := filepath.EvalSymlinks("/tmp") // /private/tmp on macOS
	cwd, _ := filepath.EvalSymlinks(fmt.Sprint(rec["cwd"]))
	if owner == nil || owner["pid"] == nil || rec["program"] != "resumer" || rec["chosen"] != true || rec["trusted"] != true || rec["rule"] != "resumer" ||
		fmt.Sprint(rec["command"]) != fmt.Sprint([]any{script, "first"}) || cwd != tmp || time.Since(when) > time.Minute {
		t.Fatalf("program_resume_records: %v", rec)
	}
	// No rule names "other": reported, not trusted, so not saved.
	for end := time.Now().Add(5 * time.Second); len(records(otherBlock)) == 0 && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	recs = r.must("com.superlogical.terminal.program_resume_records", map[string]any{"session_id": sid,
		"block_id": otherBlock})["records"].([]any)
	// Rex leaves trusted and rule out for a record it doesn't trust.
	if len(recs) != 1 || recs[0].(map[string]any)["trusted"] != nil || recs[0].(map[string]any)["untrusted_reason"] != "no_rule" {
		t.Fatalf("untrusted record: %v", recs)
	}
	// Saved with the variables the rule keeps, and only those.
	if snap := srv.snapshotForTest(); !strings.Contains(snap, `"env":["KEPT=k2"]`) || !strings.Contains(snap, `"env":["KEPT=k1"]`) ||
		strings.Contains(snap, "GONE=g") {
		t.Fatalf("saved: %s", snap)
	}
	srv.Close()

	srv2, url2 := startWith(t, opts)
	if n, err := srv2.RestoreSessions(); err != nil || n != 1 {
		t.Fatalf("restored %d: %v", n, err)
	}
	r2 := connect(t, url2, nil)
	r2.must("session.attach", map[string]any{"session_id": sid})
	waitFor := func(block, want string, times int) string {
		var got string
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if got = screen(r2, block); strings.Count(got, want) >= times {
				return got
			}
		}
		t.Fatalf("no %q in:\n%s", want, got)
		return ""
	}
	// The first process: the program again, its output after the old.
	got := waitFor(firstBlock, "resumer first running", 2)
	// With the variable the rule keeps, not the one it drops.
	if strings.Count(got, "KEPT=k2 GONE=") != 2 || strings.Count(got, "GONE=g2") != 1 {
		t.Fatalf("environment after the restart:\n%s", got)
	}
	// The banner, cut to the screen's width (a long temporary path is).
	if i := strings.Index(got, "resuming "); i < 0 {
		t.Fatalf("no banner:\n%s", got)
	} else if banner, _, _ := strings.Cut(got[i:], " ──"); !strings.HasPrefix("resuming "+script+" first", strings.TrimSuffix(banner, "...")) {
		t.Fatalf("banner %q, for %s", banner, script)
	}
	time.Sleep(300 * time.Millisecond)
	if got := screen(r2, otherBlock); strings.Count(got, "resumer other running") != 1 || strings.Contains(got, "resuming") {
		t.Fatalf("resumed what no rule trusts:\n%s", got)
	}
	// The shell: the helper typed, with the argv and directory in a file.
	want, _ := json.Marshal(map[string]any{"argv": []string{script, "prompt"}, "cwd": dir, "env": []string{"KEPT=k1"}})
	waitFor(shellBlock, "helper: "+string(want), 1)
	files, _ := os.ReadDir(filepath.Join(state, "resume"))
	if len(files) != 0 {
		// The stand-in doesn't remove it; atlantis _resume does. A new
		// start clears what is left.
		srv2.clearResumeFiles()
		if files, _ = os.ReadDir(filepath.Join(state, "resume")); len(files) != 0 {
			t.Fatal("resume files left")
		}
	}

	// Without ProgramResume, no token, and nothing resumed.
	srv2.Close()
	srv3, url3 := startWith(t, Options{StateDir: state, Persist: true})
	srv3.RestoreSessions()
	r3 := connect(t, url3, nil)
	r3.must("session.attach", map[string]any{"session_id": sid})
	time.Sleep(500 * time.Millisecond)
	got = r3.must("com.superlogical.terminal.format", map[string]any{"session_id": sid, "block_id": firstBlock,
		"args": map[string]any{"format": "plain", "trim": true}})["content"].(string)
	if last := got[strings.LastIndex(got, "── restored"):]; strings.Contains(last, "resuming") || strings.Contains(last, "running") {
		t.Fatalf("resumed without ProgramResume:\n%s", got)
	}
}

func TestInspectHelpAndListDir(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	other := connect(t, url, nil)
	otherID := other.must("server.whoami", map[string]any{})["client_id"].(string)
	other.must("client.keymap", map[string]any{"actions": []any{map[string]any{"name": "app.hello", "title": "Hello"}}})

	got := r.must("client.inspect", map[string]any{"client_id": otherID})
	cl := got["client"].(map[string]any)
	pr := cl["principal"].(map[string]any)
	if cl["client_id"] != otherID || cl["info"].(map[string]any)["name"] != "test" || cl["connected_at"] == nil ||
		cl["connection_state"] != "connected" || pr["transport"] != "tcp" || pr["display"] != "anonymous" {
		t.Fatalf("client.inspect: %v", got)
	}
	if acts, _ := got["actions"].([]any); len(acts) != 1 || acts[0].(map[string]any)["name"] != "app.hello" {
		t.Fatalf("client.inspect actions: %v", got)
	}
	if _, e := r.call("client.inspect", map[string]any{"client_id": "client:nobody"}); e["code"] != "not_found" {
		t.Fatalf("an unknown client: %v", e)
	}
	if _, e := r.call("client.inspect", map[string]any{}); e["code"] != "invalid_request" && e["code"] != "bad_request" {
		t.Fatalf("no client_id: %v", e)
	}

	// session.help: the catalogue, for an attached session.
	root := realTempDir(t)
	for _, d := range []string{"Alpha", "apple", ".hidden", "zoo", "denied"} {
		os.Mkdir(filepath.Join(root, d), 0o755)
	}
	os.Chmod(filepath.Join(root, "denied"), 0)
	defer os.Chmod(filepath.Join(root, "denied"), 0o755)
	os.WriteFile(filepath.Join(root, "afile"), nil, 0o644)
	os.Symlink("Alpha", filepath.Join(root, "linkdir"))
	os.Symlink("afile", filepath.Join(root, "linkfile"))
	os.Symlink("missing", filepath.Join(root, "broken"))
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"cwd": root, "command": []any{"sleep", "30"}}}}}}})
	sid := created["session_id"].(string)
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)
	if _, e := r.call("session.help", map[string]any{"session_id": sid}); e["code"] != "conflict" {
		t.Fatalf("session.help unattached: %v", e)
	}
	r.must("session.attach", map[string]any{"session_id": sid})
	if h := r.must("session.help", map[string]any{"session_id": sid}); len(h["methods"].([]any)) < 60 {
		t.Fatalf("session.help: %v", h)
	}

	// list_dir.
	dirs := []string{".hidden", "Alpha", "apple", "denied", "linkdir:symlink", "zoo"}
	for _, c := range []struct {
		args      map[string]any
		status    string
		names     []string
		truncated bool
	}{
		{map[string]any{"path": root}, "ok", dirs, false},
		{map[string]any{"path": root, "files": true}, "ok", append(append([]string{}, dirs...), "afile:file", "linkfile:file:symlink"), false},
		{map[string]any{"path": root, "prefix": "A"}, "ok", []string{"Alpha", "apple"}, false},
		{map[string]any{"path": root, "limit": 1}, "ok", nil, true},
		{map[string]any{"path": root + "/missing"}, "missing", []string{}, false},
		{map[string]any{"path": root + "/afile"}, "not_dir", []string{}, false},
		{map[string]any{"path": "Alpha"}, "ok", []string{}, false}, // the terminal's directory's
		{map[string]any{"path": "~other"}, "missing", []string{}, false},
	} {
		out := r.must("com.superlogical.terminal.list_dir", map[string]any{"session_id": sid, "block_id": block, "args": c.args})
		if out["status"] != c.status || out["truncated"] != c.truncated || out["home"] == "" {
			t.Fatalf("list_dir %v: %v", c.args, out)
		}
		var names []string
		for _, raw := range out["entries"].([]any) {
			e := raw.(map[string]any)
			n := e["name"].(string)
			if e["file"] == true {
				n += ":file"
			}
			if e["symlink"] == true {
				n += ":symlink"
			}
			names = append(names, n)
		}
		if c.truncated {
			if len(names) != 1 {
				t.Fatalf("list_dir limit: %v", out)
			}
			continue
		}
		sort.Strings(names)
		sort.Strings(c.names)
		if strings.Join(names, ",") != strings.Join(c.names, ",") {
			t.Fatalf("list_dir %v: %v, want %v", c.args, names, c.names)
		}
		if c.args["path"] == "Alpha" && out["path"] != filepath.Join(root, "Alpha") {
			t.Fatalf("relative to the terminal: %v", out)
		}
	}
	if os.Geteuid() != 0 {
		out := r.must("com.superlogical.terminal.list_dir", map[string]any{"session_id": sid, "block_id": block,
			"args": map[string]any{"path": root + "/denied"}})
		if out["status"] != "denied" {
			t.Fatalf("list_dir denied: %v", out)
		}
	}
}

// target.resolve and target.complete: tuxosaurus's cases, and atlantis's
// short ids (the start of an id).
func TestTargets(t *testing.T) {
	_, url := start(t)
	c := connect(t, url, nil)
	window := func(label string) map[string]any {
		return map[string]any{"window_label": label, "layout": map[string]any{"block": map[string]any{"flavor": shellFlavor,
			"options": map[string]any{"command": []any{"sleep", "60"}}}}}
	}
	created := c.must("session.create", map[string]any{"label": "resolve-alpha", "initial_windows": []any{window("first"), window("second")}})
	sid := created["session_id"].(string)
	c.must("session.attach", map[string]any{"session_id": sid})
	digits := strings.ReplaceAll(strings.TrimPrefix(sid, "session:"), "-", "")
	for _, q := range []string{"RESOLVE-ALPHA", sid, digits[len(digits)-6:], digits[:8]} {
		res := c.must("target.resolve", map[string]any{"kinds": []any{"session"}, "queries": []any{q}})["results"].([]any)[0].(map[string]any)
		if res["status"] != "resolved" || res["target"].(map[string]any)["session_id"] != sid {
			t.Fatalf("session query %q: %v", q, res)
		}
	}
	windows := created["initial_windows"].([]any)
	windowID := windows[0].(map[string]any)["window_id"]
	firstBlock := windows[0].(map[string]any)["block_ids"].([]any)[0]
	secondWindow := windows[1].(map[string]any)["window_id"]
	secondBlock := windows[1].(map[string]any)["block_ids"].([]any)[0]
	resolve := func(kinds []any, query string, ctx, scope map[string]any) map[string]any {
		a := map[string]any{"kinds": kinds, "queries": []any{query}}
		if ctx != nil {
			a["context"] = ctx
		}
		if scope != nil {
			a["scope"] = scope
		}
		return c.must("target.resolve", a)["results"].([]any)[0].(map[string]any)
	}
	if got := resolve([]any{"window"}, "1", nil, map[string]any{"session": sid}); got["status"] != "resolved" ||
		got["target"].(map[string]any)["window_id"] != windowID {
		t.Fatalf("window position: %v", got)
	}
	// A detached block: completed, and where it is.
	split := c.must("session.new_split", map[string]any{"session_id": sid, "anchor_id": secondBlock,
		"direction": "horizontal", "side": "after", "layout": map[string]any{"block": map[string]any{"flavor": shellFlavor, "label": "Loose",
			"options": map[string]any{"command": []any{"sleep", "60"}}}}})
	loose := split["block_ids"].([]any)[0]
	c.must("session.detach_block", map[string]any{"session_id": sid, "block_id": loose})
	comp := c.must("target.complete", map[string]any{"kinds": []any{"block"}, "prefix": " lo ", "scope": map[string]any{"session": sid}})["completions"].([]any)
	if len(comp) != 1 {
		t.Fatalf("detached completion: %v", comp)
	}
	if one := comp[0].(map[string]any); one["value"] != "Loose" || one["form"] != "label" ||
		one["target"].(map[string]any)["block_id"] != loose || one["target"].(map[string]any)["where"] != "detached" {
		t.Fatalf("detached completion: %v", one)
	}
	// Completion forms: labels, positions, then short ids.
	comp = c.must("target.complete", map[string]any{"kinds": []any{"window"}, "prefix": "", "scope": map[string]any{"session": sid}})["completions"].([]any)
	var forms []string
	for _, x := range comp {
		forms = append(forms, x.(map[string]any)["form"].(string)+"="+x.(map[string]any)["value"].(string))
	}
	if len(forms) != 6 || forms[0] != "label=first" || forms[2] != "ordinal=1" || !strings.HasPrefix(forms[4], "id=") || len(forms[4]) != 11 {
		t.Fatalf("window completions: %v", forms)
	}

	clientID := c.welcome["client"].(map[string]any)["id"]
	c.must("client.set_label", map[string]any{"label": "target-client"})
	if got := resolve([]any{"client"}, "TARGET-CLIENT", nil, nil); got["status"] != "resolved" ||
		got["target"].(map[string]any)["client_id"] != clientID {
		t.Fatalf("client by label: %v", got)
	}
	for _, kinds := range [][]any{{}, {"bad"}, {"session", "session"}, {"client", "block"}} {
		if _, e := c.call("target.complete", map[string]any{"kinds": kinds, "prefix": ""}); e["code"] != "bad_request" {
			t.Fatalf("kinds %v accepted: %v", kinds, e)
		}
	}
	if _, e := c.call("target.resolve", map[string]any{"kinds": []any{"session"}, "queries": []any{}}); e["code"] != "bad_request" {
		t.Fatalf("no queries: %v", e)
	}
	if _, e := c.call("target.resolve", map[string]any{"kinds": []any{"session"}, "queries": []any{"x"},
		"scope": map[string]any{"session": sid}}); e["code"] != "bad_request" {
		t.Fatalf("a scope for sessions: %v", e)
	}

	second := c.must("session.create", map[string]any{"label": "resolve-beta", "initial_windows": []any{window("first")}})
	secondID := second["session_id"].(string)
	c.must("session.attach", map[string]any{"session_id": secondID})
	for _, kind := range []string{"session", "window", "block"} {
		if got := resolve([]any{kind}, "", nil, nil); got["status"] != "ambiguous" {
			t.Fatalf("default %s across sessions: %v", kind, got)
		}
	}
	for _, it := range []struct {
		kinds      []any
		query      string
		ctx, scope map[string]any
		key        string
		want       any
	}{
		{[]any{"session"}, "", map[string]any{"session_id": sid}, nil, "session_id", sid},
		{[]any{"window"}, "", map[string]any{"session_id": sid, "block_id": firstBlock}, nil, "window_id", windowID},
		{[]any{"block"}, "", map[string]any{"session_id": sid}, map[string]any{"window": "second"}, "block_id", secondBlock},
		{[]any{"block", "session", "window"}, "", map[string]any{"session_id": sid, "block_id": firstBlock}, nil, "block_id", firstBlock},
		{[]any{"window"}, "second", map[string]any{"session_id": sid}, nil, "window_id", secondWindow},
		{[]any{"client"}, "", map[string]any{"client_id": clientID}, nil, "client_id", clientID},
	} {
		got := resolve(it.kinds, it.query, it.ctx, it.scope)
		if got["status"] != "resolved" || got["target"].(map[string]any)[it.key] != it.want {
			t.Fatalf("default/scoped %+v: %v", it, got)
		}
	}
	// The test's client is an app, so the default client is it; a command
	// line would not be.
	if got := resolve([]any{"window"}, "first", nil, nil); got["status"] != "ambiguous" || len(got["candidates"].([]any)) != 2 {
		t.Fatalf("a label in two sessions: %v", got)
	}
	if got := resolve([]any{"block"}, "", nil, map[string]any{"session": "absent"}); got["status"] != "not_found" {
		t.Fatalf("a missing session scope: %v", got)
	}
	for _, scope := range []map[string]any{{"session": "absent"}, {"window": "first"}} {
		if got := c.must("target.complete", map[string]any{"kinds": []any{"block"}, "prefix": "", "scope": scope})["completions"].([]any); len(got) != 0 {
			t.Fatalf("an unresolved scope completed: %v", got)
		}
	}
	// A whole id matches only by id, never a label; a label beats a position.
	c.must("session.set_window_label", map[string]any{"session_id": sid, "window_id": windowID, "label": secondID})
	if got := resolve([]any{"window"}, secondID, map[string]any{"session_id": sid}, nil); got["status"] != "not_found" {
		t.Fatalf("a whole id matched a label: %v", got)
	}
	c.must("session.set_window_label", map[string]any{"session_id": sid, "window_id": windowID, "label": "2"})
	if got := resolve([]any{"window"}, "2", map[string]any{"session_id": sid}, nil); got["target"].(map[string]any)["window_id"] != windowID {
		t.Fatalf("a position beat a label: %v", got)
	}
}

// OSC 52 clipboard writes: kept, announced, read in chunks (tuxosaurus's
// cases).
func TestClipboard(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	program := `import base64, os, tty
tty.setraw(0)
os.write(1, b"CLIPBOARD_READY\r\n")
while True:
    command = os.read(0, 1)
    text = {b"s": b"clip text", b"l": b"x" * 100000, b"u": "A🙂B\n".encode(), b"e": b""}[command]
    os.write(1, b"\x1b]52;c;" + base64.b64encode(text) + b"\x07CLIPBOARD_COMMAND:" + command + b"\r\n")
`
	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "all"})
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"python3", "-u", "-c", program}}}}}}})
	sid := created["session_id"].(string)
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	args := func(a map[string]any) map[string]any {
		return map[string]any{"session_id": sid, "block_id": block, "args": a}
	}
	screen := func() string {
		return r.must("com.superlogical.terminal.format", args(map[string]any{"trim": true}))["content"].(string)
	}
	for i := 0; i < 200 && !strings.Contains(screen(), "CLIPBOARD_READY"); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if _, e := r.call("com.superlogical.terminal.clipboard_read", args(map[string]any{})); e["code"] != "not_found" {
		t.Fatalf("an empty clipboard: %v", e)
	}
	for index, c := range []struct{ command, text string }{{"s", "clip text"}, {"l", strings.Repeat("x", 100000)},
		{"u", "A🙂B\n"}, {"s", "clip text"}, {"s", "clip text"}} {
		r.must("com.superlogical.terminal.write", args(map[string]any{"data": c.command}))
		var ev map[string]any
		for ev == nil || ev["name"] != "clipboard_written" || ev["block_id"] != block {
			ev = r.event("block_event")
		}
		written := ev["payload"].(map[string]any)
		want := map[string]any{"id": float64(index + 1), "bytes": float64(len(c.text))}
		if c.command != "l" {
			want["text"] = c.text
		}
		if fmt.Sprint(written) != fmt.Sprint(want) {
			t.Fatalf("clipboard_written %s: %v, want %v", c.command, written, want)
		}
		var got string
		for {
			out := r.must("com.superlogical.terminal.clipboard_read", args(map[string]any{"offset": len(got), "max_bytes": 8192}))
			chunk := out["data"].(string)
			got += chunk
			if out["id"] != want["id"] || out["total"] != float64(len(c.text)) {
				t.Fatalf("chunk: %v", out)
			}
			if out["eof"] == true {
				break
			}
			if chunk == "" {
				t.Fatal("a chunk made no progress")
			}
		}
		if got != c.text {
			t.Fatal("the chunks changed the text")
		}
		if c.command == "u" {
			out := r.must("com.superlogical.terminal.clipboard_read", args(map[string]any{"offset": 1, "max_bytes": 1}))
			if out["data"] != "🙂" || out["eof"] != false {
				t.Fatalf("a character across the budget: %v", out)
			}
		}
		for _, bad := range []struct {
			a    map[string]any
			code string
		}{{map[string]any{"id": 99999}, "not_found"}, {map[string]any{"offset": -1}, "bad_request"},
			{map[string]any{"max_bytes": -1}, "bad_request"}, {map[string]any{"offset": 1.5}, "bad_request"}} {
			if _, e := r.call("com.superlogical.terminal.clipboard_read", args(bad.a)); e["code"] != bad.code {
				t.Fatalf("%v: %v", bad.a, e)
			}
		}
	}
	// Four kept: the first has gone.
	if _, e := r.call("com.superlogical.terminal.clipboard_read", args(map[string]any{"id": 1})); e["code"] != "not_found" {
		t.Fatalf("the fifth write didn't push out the first: %v", e)
	}
	// An empty write stores nothing.
	r.must("com.superlogical.terminal.write", args(map[string]any{"data": "e"}))
	for i := 0; i < 200 && !strings.Contains(screen(), "CLIPBOARD_COMMAND:e"); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if out := r.must("com.superlogical.terminal.clipboard_read", args(map[string]any{})); out["id"] != float64(5) || out["data"] != "clip text" {
		t.Fatalf("after an empty write: %v", out)
	}
}

// format with max_bytes and blob_read; modes; input_mode.
func TestTerminalStreamMethods(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	// Prints lines on "p", turns echo off on "e", and switches to the
	// alternate screen with bracketed paste on "a" (each sent as a line:
	// the PTY starts a line at a time).
	program := `import os, sys, termios, tty
os.write(1, b"STREAM_READY\r\n")
while True:
    command = os.read(0, 1)
    if command == b"p":
        os.write(1, b"".join(b"line %04d \xf0\x9f\x99\x82\r\n" % i for i in range(300)) + b"PRINTED\r\n")
    elif command == b"e":
        attrs = termios.tcgetattr(0)
        attrs[3] &= ~(termios.ECHO | termios.ICANON)
        termios.tcsetattr(0, termios.TCSANOW, attrs)
        os.write(1, b"ECHO_OFF\r\n")
    elif command == b"a":
        os.write(1, b"\x1b[?1049h\x1b[?2004hALT\r\n")
`
	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "all"})
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"python3", "-u", "-c", program}}}}}}})
	sid := created["session_id"].(string)
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	args := func(a map[string]any) map[string]any {
		return map[string]any{"session_id": sid, "block_id": block, "args": a}
	}
	call := func(method string, a map[string]any) map[string]any {
		return r.must("com.superlogical.terminal."+method, args(a))
	}
	waitText := func(want string) string {
		var got string
		for i := 0; i < 300; i++ {
			if got = call("format", map[string]any{"format": "text", "trim": true})["content"].(string); strings.Contains(got, want) {
				return got
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("no %q in %q", want, got)
		return ""
	}
	waitText("STREAM_READY")

	if _, e := r.call("com.superlogical.terminal.blob_read", args(map[string]any{})); e["code"] != "not_found" {
		t.Fatalf("blob_read with nothing kept: %v", e)
	}
	call("write", map[string]any{"data": "p\n"})
	whole := waitText("PRINTED")

	// It fits: all of it, eof.
	out := call("format", map[string]any{"trim": true, "max_bytes": 1 << 20})
	if out["content"] != whole || out["eof"] != true || out["id"] != nil || out["total"] != float64(len(whole)) {
		t.Fatalf("format that fits: %v", out["eof"])
	}
	// It doesn't: the first part and an id; blob_read has the rest.
	out = call("format", map[string]any{"trim": true, "max_bytes": 1000})
	got := out["content"].(string)
	id := out["id"]
	if id == nil || out["eof"] != nil || out["total"] != float64(len(whole)) || len(got) > 1000 || !strings.HasPrefix(whole, got) {
		t.Fatalf("format in parts: id %v eof %v total %v, %d bytes", id, out["eof"], out["total"], len(got))
	}
	for {
		part := call("blob_read", map[string]any{"id": id, "offset": len(got), "max_bytes": 777})
		if part["id"] != id || part["total"] != float64(len(whole)) {
			t.Fatalf("blob_read: %v", part)
		}
		data := part["data"].(string)
		if data == "" && part["eof"] != true {
			t.Fatal("a part made no progress")
		}
		got += data
		if part["eof"] == true {
			break
		}
	}
	if got != whole {
		t.Fatal("the parts don't make the whole")
	}
	if part := call("blob_read", map[string]any{"offset": 0}); part["id"] != id {
		t.Fatalf("blob_read without id reads the newest: %v", part["id"])
	}
	for _, bad := range []struct {
		method string
		a      map[string]any
		code   string
	}{{"blob_read", map[string]any{"id": 99999}, "not_found"}, {"blob_read", map[string]any{"offset": -1}, "bad_request"},
		{"format", map[string]any{"format": "pdf"}, "bad_request"}, {"format", map[string]any{"max_bytes": -1}, "bad_request"},
		{"format", map[string]any{"bogus": true}, "bad_request"}} {
		if _, e := r.call("com.superlogical.terminal."+bad.method, args(bad.a)); e["code"] != bad.code {
			t.Fatalf("%s %v: %v", bad.method, bad.a, e)
		}
	}
	if vt := call("format", map[string]any{"format": "vt", "extra_modes": true, "extra_cursor": true})["content"].(string); !strings.Contains(vt, "PRINTED") {
		t.Fatalf("vt with extras: %q", vt)
	}

	mode := func(modes map[string]any, name string) map[string]any {
		for _, m := range modes["modes"].([]any) {
			if m := m.(map[string]any); m["name"] == name {
				return m
			}
		}
		t.Fatalf("no mode %s", name)
		return nil
	}
	modes := call("modes", map[string]any{})
	if modes["screen"] != "primary" || mode(modes, "wraparound")["set"] != true || mode(modes, "wraparound")["default"] != true ||
		mode(modes, "bracketed_paste")["set"] != false || mode(modes, "insert")["ansi"] != true || mode(modes, "cursor_keys")["ansi"] != nil {
		t.Fatalf("modes at the start: %v", modes)
	}
	in := call("input_mode", map[string]any{})
	if in["echo"] != true || in["canonical"] != true || in["signals"] != true {
		t.Fatalf("input_mode at the start: %v", in)
	}

	call("write", map[string]any{"data": "e\n"})
	waitText("ECHO_OFF")
	if in := call("input_mode", map[string]any{}); in["echo"] != false || in["canonical"] != false || in["signals"] != true {
		t.Fatalf("input_mode with echo off: %v", in)
	}
	call("write", map[string]any{"data": "a\n"})
	waitText("ALT")
	modes = call("modes", map[string]any{})
	if modes["screen"] != "alternate" || mode(modes, "bracketed_paste")["set"] != true ||
		mode(modes, "alt_screen_save_cursor_clear_enter")["set"] != true {
		t.Fatalf("modes on the alternate screen: %v", modes)
	}
}

// client.set_script: key handlers, as tuxosaurus tests Rex's.
func TestClientScripts(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "all"})
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"sleep", "60"}}}}}}})
	sid := created["session_id"].(string)
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	set := func(src string) (map[string]any, map[string]any) {
		return r.call("client.set_script", map[string]any{"scripts": []any{map[string]any{"name": "keys.lua", "source": src}}})
	}
	key := func(name, text, mods string, cp int, prefix []any) map[string]any {
		in := map[string]any{"session_id": sid, "block_id": block, "key": map[string]any{"key": name, "text": text, "mods": mods,
			"consumed_mods": "", "unshifted_codepoint": cp, "composing": false, "action": "press"}}
		if prefix != nil {
			in["prefix"] = prefix
		}
		return r.must("client.key", in)
	}
	ctrlN := func() any { return key("key_n", "\x0e", "ctrl", 'n', nil)["handled"] }

	loaded, e := set("rex.bind('ctrl+n', function() return true end)\nrex.bind('ctrl+b>x', function() return true end)")
	if e != nil || fmt.Sprint(loaded["bindings"]) != "[ctrl+n]" {
		t.Fatalf("set_script: %v %v", loaded, e)
	}
	km := r.must("client.keymap", map[string]any{"server_actions": "none"})
	forward := 0
	for _, b := range km["bindings"].([]any) {
		if b.(map[string]any)["action"] == "client.key.forward" {
			forward++
		}
	}
	if forward != 2 {
		t.Fatalf("the handlers in the keymap: %v", km["bindings"])
	}
	if ctrlN() != true {
		t.Fatal("ctrl+n not consumed")
	}
	if got := key("key_x", "x", "", 'x', []any{"ctrl+b"}); got["handled"] != true {
		t.Fatalf("a sequence not consumed: %v", got)
	}
	if got := key("key_y", "y", "", 'y', nil); got["handled"] != false {
		t.Fatalf("an unbound key: %v", got)
	}
	// Physical keys.
	set("rex.bind('ctrl+[KeyN]', function() return true end)")
	if ctrlN() != true {
		t.Fatal("ctrl+[KeyN] not consumed")
	}
	// Broken Lua: refused, and the scripts before stay.
	if _, e := set("invalid lua !!"); e["code"] != "bad_request" {
		t.Fatalf("broken Lua: %v", e)
	}
	if ctrlN() != true {
		t.Fatal("a failed set_script dropped the running scripts")
	}
	// Sandboxed; only true consumes.
	for _, v := range []string{"true", "false", "nil", "1"} {
		if _, e := set("assert(os==nil and io==nil and require==nil and load==nil)\nrex.bind('ctrl+n', function() return " + v + " end)"); e != nil {
			t.Fatal(e)
		}
		if got := ctrlN(); got != (v == "true") {
			t.Fatalf("return %s: handled %v", v, got)
		}
	}
	// Bindings made in a handler don't widen the keys; unbinding stops one.
	set("rex.bind('ctrl+n', function() rex.bind('ctrl+x', function() return true end); rex.unbind('ctrl+n'); return true end)")
	if ctrlN() != true || ctrlN() != false {
		t.Fatal("unbinding from a handler")
	}
	if got := key("key_x", "\x18", "ctrl", 'x', nil); got["handled"] != false {
		t.Fatal("a later binding widened the keys")
	}
	// The handler's context, and rex.call as the client.
	set(`rex.bind('ctrl+n', function(ctx, key)
		rex.call('session.set_block_label', {session_id = ctx.session_id, block_id = ctx.block_id, label = key.key})
		return true end)`)
	ctrlN()
	if d := r.must("session.describe_block", map[string]any{"session_id": sid, "block_id": block})["block"].(map[string]any); d["label"] != "key_n" {
		t.Fatalf("rex.call from a handler: %v", d)
	}
	// A failing handler fails client.key; a runaway one is stopped.
	set("rex.bind('ctrl+n', function() error('boom') end)")
	in := map[string]any{"session_id": sid, "block_id": block, "key": map[string]any{"key": "key_n", "mods": "ctrl", "unshifted_codepoint": 'n', "action": "press"}}
	if _, e := r.call("client.key", in); e["code"] != "action_failed" || !strings.Contains(fmt.Sprint(e["message"]), "boom") {
		t.Fatalf("a failing handler: %v", e)
	}
	old := config.ScriptTimeout
	config.ScriptTimeout = 300 * time.Millisecond
	defer func() { config.ScriptTimeout = old }()
	set("rex.bind('ctrl+n', function() while true do end end)")
	if _, e := r.call("client.key", in); e["code"] != "action_failed" {
		t.Fatalf("a runaway handler: %v", e)
	}
	if _, e := set("while true do end"); e["code"] != "bad_request" {
		t.Fatalf("a runaway load: %v", e)
	}
	// Bad prefixes; diagnostics for bad keys, the good ones kept.
	if _, e := r.call("client.key", map[string]any{"session_id": sid, "block_id": block, "prefix": []any{"ctrl+"},
		"key": map[string]any{"key": "key_x", "action": "press"}}); e["code"] != "bad_request" {
		t.Fatalf("a bad prefix: %v", e)
	}
	d, _ := set("rex.bind('ctrl+notakey', function() return true end)\nrex.bind('ctrl+n', function() return true end)")
	if ds, _ := d["diagnostics"].([]any); len(ds) == 0 {
		t.Fatalf("no diagnostic: %v", d)
	}
	if ctrlN() != true {
		t.Fatal("a bad binding dropped the good ones")
	}
	// init.lua's rex.action and rex.set, as Rex (snapshot 2671) takes them:
	// loaded, with a diagnostic; the actions aren't offered.
	diags := func(src string) string {
		d, e := set(src)
		if e != nil {
			t.Fatalf("%s: %v", src, e)
		}
		return fmt.Sprint(d["diagnostics"])
	}
	act := "rex.action{name = 'x', title = 'X', run = function() end}\n"
	if got := diags(act); got != "[map[message:1 action defined here is not offered anywhere. Actions in a client script run from a later version of Rex severity:warning]]" {
		t.Fatalf("an action: %s", got)
	}
	if got := diags(act + act + "rex.bind('ctrl+n', function() return true end)"); !strings.Contains(got, "2 actions defined here are not offered anywhere") {
		t.Fatalf("two actions: %s", got)
	}
	if ctrlN() != true {
		t.Fatal("the handler beside the actions")
	}
	if got := diags("rex.action{name = 'x', run = function() end}"); got != `[map[message:rex.action: field "title" is required severity:error source:keys.lua:1]]` {
		t.Fatalf("an action without a title: %s", got)
	}
	if got := diags("rex.set('a', 'b')"); !strings.Contains(got, "rex.set: settings are set in the server's init.lua, so this call has no effect") {
		t.Fatalf("rex.set: %s", got)
	}
	for _, a := range r.must("client.keymap", map[string]any{"server_actions": "none"})["actions"].([]any) {
		if a.(map[string]any)["name"] == "x" {
			t.Fatal("a client script's action offered")
		}
	}
	// Another client isn't affected; none: nothing consumed.
	r2 := connect(t, url, nil)
	r2.must("session.attach", map[string]any{"session_id": sid})
	if got := r2.must("client.key", in); got["handled"] != false {
		t.Fatal("another client's key went to these scripts")
	}
	r.must("client.set_script", map[string]any{"scripts": nil})
	if ctrlN() != false {
		t.Fatal("scripts cleared, still consumed")
	}
	if _, e := r.call("client.set_script", map[string]any{}); e["code"] != "bad_request" {
		t.Fatal("scripts missing")
	}
}

// rex.block.call from an action: Rex's "new branch" example, typing a
// command at the pane's prompt.
func TestActionBlockCall(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "init.lua")
	os.WriteFile(cfgPath, []byte(`
rex.action{name = 'type_it', title = 'Type it', run = function(ctx, args)
  local out, err = rex.block.call('com.superlogical.terminal', 'write', {data = 'echo TYPED_' .. args.what .. '\r'})
  if out == nil then error(err) end
  return 'ok'
end}
rex.action{name = 'bad_method', title = 'Bad', run = function()
  local out, err = rex.block.call('com.superlogical.terminal', 'nonsense', {})
  return err
end}
`), 0o600)
	_, url := startWith(t, Options{ConfigPath: cfgPath, StateDir: dir})
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "all"})
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"sh"}}}}}}})
	sid := created["session_id"].(string)
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	out := r.must("client.action", map[string]any{"action": "type_it", "session_id": sid, "block_id": block,
		"args": map[string]any{"what": "BRANCH"}})
	if out["result"] != "ok" {
		t.Fatalf("type_it: %v", out)
	}
	screen := ""
	// Its output, on a line of its own. (Counting matches doesn't do: the
	// shell can echo typing that comes before its prompt, and again after.)
	for i := 0; i < 300 && !strings.Contains(screen, "\nTYPED_BRANCH\n"); i++ {
		screen = r.must("com.superlogical.terminal.format", map[string]any{"session_id": sid, "block_id": block,
			"args": map[string]any{"trim": true}})["content"].(string) + "\n"
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(screen, "\nTYPED_BRANCH\n") {
		t.Fatalf("the command didn't run at the prompt:\n%s", screen)
	}
	out = r.must("client.action", map[string]any{"action": "bad_method", "session_id": sid, "block_id": block})
	if res, _ := out["result"].(string); !strings.HasPrefix(res, "method_not_found") && !strings.HasPrefix(res, "bad_request") {
		t.Fatalf("a failing block call returns its error: %v", out)
	}
	// Without a block (no session given): nil and why, not a crash.
	if _, e := r.call("client.action", map[string]any{"action": "type_it", "args": map[string]any{"what": "X"}}); e["code"] != "internal" ||
		!strings.Contains(fmt.Sprint(e["message"]), "no block") {
		t.Fatalf("no block: %v", e)
	}
}

// realTempDir is t.TempDir with symlinks resolved, as a process's working
// directory is reported (macOS: /var is /private/var).
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// --trace: each control message, both ways, on a line of its own.
func TestTrace(t *testing.T) {
	var buf lockedBuffer
	_, url := startWith(t, Options{Trace: &buf})
	r := connect(t, url, nil)
	r.must("server.version", map[string]any{})
	r.call("no.such.method", map[string]any{})
	var lines []string
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if lines = strings.Split(strings.TrimSpace(buf.String()), "\n"); len(lines) >= 6 {
			break
		}
	}
	has := func(dir, text string) bool {
		for _, l := range lines {
			if f := strings.SplitN(l, " ", 4); len(f) == 4 && strings.HasPrefix(f[1], "client:") && f[2] == dir &&
				strings.Contains(f[3], text) {
				return true
			}
		}
		return false
	}
	hello := false
	for _, l := range lines {
		if f := strings.SplitN(l, " ", 4); len(f) == 4 && strings.HasPrefix(f[1], "hello:") && f[2] == "->" &&
			strings.Contains(f[3], `"type":"hello"`) {
			hello = true
		}
	}
	if !hello || !has("->", `"method":"server.version"`) || !has("<-", `"type":"response"`) ||
		!has("->", `"method":"no.such.method"`) || !has("<-", `"method_not_found"`) {
		t.Fatalf("trace:\n%s", strings.Join(lines, "\n"))
	}
}

// What Rex's own app needs, from tracing it: the revisions in a
// bootstrap's server_status (API revision 2), ports (15) and own_block's
// request mode.
func TestRexAppNeeds(t *testing.T) {
	_, url := startWith(t, Options{})
	app := connect(t, url, nil)
	created := app.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"sh"}}}}}}})
	sid := created["session_id"].(string)
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)

	boot := app.must("session.bootstrap", map[string]any{"attach_session_ids": []any{}, "event_scope": "session"})
	st := boot["server_status"].(map[string]any)
	if st["api_revision"] != float64(apiRevision) || st["api_min_revision"] != float64(apiMinRevision) {
		t.Fatalf("bootstrap server_status: %v", st)
	}
	if st := app.must("server.status", map[string]any{}); st["api_revision"] != float64(apiRevision) {
		t.Fatalf("server.status: %v", st)
	}
	// attach_session_ids: [] attaches none, even with a session there, as
	// Rex's app expects; left out, one is chosen, and tickets name their
	// data_ref_id.
	if boot["selected_session"] != nil || len(boot["attached_sessions"].([]any)) != 0 || boot["data_tickets"] != nil {
		t.Fatalf("an empty attach_session_ids attached something: %v", boot)
	}
	tickets := []any{map[string]any{"creator_name": terminalCreator, "data_ref_id": "terminal", "subprotocol": terminalProtocol}}
	chosen := connect(t, url, nil).must("session.bootstrap", map[string]any{"event_scope": "session", "data_tickets": tickets})
	if sel, _ := chosen["selected_session"].(map[string]any); sel == nil || sel["view"] == nil {
		t.Fatalf("no session chosen: %v", chosen)
	}
	if tk, _ := chosen["data_tickets"].([]any); len(tk) != 1 || tk[0].(map[string]any)["data_ref_id"] != "terminal" ||
		tk[0].(map[string]any)["block_id"] != block {
		t.Fatalf("tickets: %v", chosen["data_tickets"])
	}
	app.must("session.attach", map[string]any{"session_id": sid})

	ports := app.must("block.method", map[string]any{"session_id": sid, "block_id": block, "method": "ports"})
	// Listed on Linux (the shell listens on none); elsewhere unsupported,
	// both lists empty.
	wantStatus := "unsupported"
	if runtime.GOOS == "linux" {
		wantStatus = "ok"
	}
	if ports["status"] != wantStatus || ports["ports"] == nil || ports["processes"] == nil {
		t.Fatalf("ports: %v", ports)
	}

	owner := func(r *rex, mode string) string {
		out := r.must("session.own_block", map[string]any{"session_id": sid, "block_ids": []any{block}, "mode": mode})
		return out["blocks"].([]any)[0].(map[string]any)["owner"].(string)
	}
	appID := owner(app, "take")
	other := connect(t, url, nil)
	other.must("session.attach", map[string]any{"session_id": sid})
	if got := owner(other, "request"); got != appID {
		t.Fatalf("request took a block its connected owner has: %s", got)
	}
	app.conn.Close(websocket.StatusNormalClosure, "")
	var got string
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if got = owner(other, "request"); got != appID {
			break
		}
	}
	if got == appID {
		t.Fatal("request didn't take a block whose owner has gone")
	}
	if _, e := other.call("session.own_block", map[string]any{"session_id": sid, "block_ids": []any{block}, "mode": "steal"}); e["code"] != "bad_request" {
		t.Fatalf("an unknown mode: %v", e)
	}
}

// Block owners: a resize or theme from anyone but the owner waits until it
// owns the block; ownership passes down a line and comes back on reconnect.
func TestBlockOwners(t *testing.T) {
	_, url := start(t)
	a := connect(t, url, nil)
	sid := a.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"shell": "/bin/sh"}}}}}})["session_id"].(string)
	view := a.must("session.attach", map[string]any{"session_id": sid})["view"].(map[string]any)
	first := view["windows"].([]any)[0].(map[string]any)["focused_block_id"].(string)
	b := connect(t, url, nil)
	b.must("session.attach", map[string]any{"session_id": sid})
	aID := a.welcome["client"].(map[string]any)["id"].(string)
	bID := b.welcome["client"].(map[string]any)["id"].(string)
	block := first
	size := func() (string, float64, float64) {
		sz := a.must("com.superlogical.terminal.size", map[string]any{"session_id": sid, "block_id": block})
		owner, _ := sz["owner"].(string)
		return owner, sz["columns"].(float64), sz["rows"].(float64)
	}
	resize := func(r *rex, cols, rows int) {
		out := r.must("com.superlogical.terminal.resize", map[string]any{"session_id": sid, "block_id": block,
			"args": map[string]any{"columns": cols, "rows": rows}})
		if len(out) != 0 {
			t.Fatalf("resize replied %v", out)
		}
	}
	own := func(r *rex, ids []any, mode string) []any {
		return r.must("session.own_block", map[string]any{"session_id": sid, "block_ids": ids, "mode": mode})["blocks"].([]any)
	}
	expect := func(what, owner string, cols, rows float64) {
		t.Helper()
		if o, c, r := size(); o != owner || c != cols || r != rows {
			t.Fatalf("%s: owner %q %vx%v, want %q %vx%v", what, o, c, r, owner, cols, rows)
		}
	}

	// A new session's blocks are no one's: a resize applies, owning nothing.
	resize(b, 100, 30)
	expect("no owner", "", 100, 30)
	own(a, []any{block}, "take")
	expect("a takes it, never having asked for a size", aID, 100, 30)
	resize(b, 110, 33)
	expect("b isn't the owner", aID, 100, 30)
	resize(a, 90, 25)
	expect("a is", aID, 90, 25)
	own(b, []any{block}, "take")
	expect("b takes it: its size", bID, 110, 33)
	if out := b.must("session.disown_block", map[string]any{"session_id": sid, "block_ids": []any{block}})["blocks"].([]any); out[0].(map[string]any)["owner"] != aID {
		t.Fatalf("disown: %v", out)
	}
	expect("back to a, next in line", aID, 90, 25)
	// request doesn't take a block a connected client owns.
	if out := own(b, nil, "request"); len(out) != 1 || out[0].(map[string]any)["owner"] != aID {
		t.Fatalf("request, every block: %v", out)
	}

	// A block made by an attached client is its.
	split := a.must("session.new_split", map[string]any{"session_id": sid, "anchor_id": first, "direction": "horizontal",
		"side": "after", "layout": map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"shell": "/bin/sh"}}}})
	block = split["block_ids"].([]any)[0].(string)
	if o, _, _ := size(); o != aID {
		t.Fatalf("a new split's owner: %q", o)
	}
	block = first

	// a's connection drops: its blocks go to b (in line, by request) …
	resize(b, 70, 20)
	a.conn.Close(websocket.StatusNormalClosure, "")
	sizeFrom := func(r *rex) (string, float64) {
		sz := r.must("com.superlogical.terminal.size", map[string]any{"session_id": sid, "block_id": block})
		owner, _ := sz["owner"].(string)
		return owner, sz["columns"].(float64)
	}
	var owner string
	var cols float64
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && owner != bID; time.Sleep(20 * time.Millisecond) {
		owner, cols = sizeFrom(b)
	}
	if owner != bID || cols != 70 {
		t.Fatalf("after a dropped: %q %v", owner, cols)
	}
	// … and come back when it reconnects.
	var again *rex
	for i := 0; i < 50; i++ {
		again = connect(t, url, map[string]any{"reconnect_token": a.welcome["client"].(map[string]any)["reconnect_token"]})
		if again.welcome["client"].(map[string]any)["resumed"] == true {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if owner, _ := sizeFrom(b); owner != aID {
		t.Fatalf("after a reconnected: %q", owner)
	}
	// Detaching gives it up for good.
	again.must("session.detach", map[string]any{"session_id": sid})
	if owner, _ := sizeFrom(b); owner != bID {
		t.Fatalf("after a detached: %q", owner)
	}
}

// Fields Rex's schemas require in replies, which Rex's app won't decode
// a reply without.
func TestRexRequiredReplyFields(t *testing.T) {
	_, url := startWith(t, Options{})
	c := connect(t, url, nil)
	shell := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"sh"}}}}
	created := c.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": shell}}})
	sid := created["session_id"].(string)
	win := created["initial_windows"].([]any)[0].(map[string]any)
	first := win["block_ids"].([]any)[0].(string)
	if win["revision"] == nil {
		t.Fatalf("session.create window: %v", win)
	}
	c.must("session.attach", map[string]any{"session_id": sid})

	need := func(method string, got map[string]any, keys ...string) {
		t.Helper()
		for _, k := range keys {
			if _, ok := got[k]; !ok {
				t.Errorf("%s: no %s in %v", method, k, got)
			}
		}
	}
	need("server.version", c.must("server.version", map[string]any{}), "rex_version", "platform", "dirty")
	need("server.status", c.must("server.status", map[string]any{}), "pid", "instance_id", "started_at", "exit_empty",
		"session_count", "config")
	need("hosts.list", c.must("hosts.list", map[string]any{}), "hosts", "hash")
	who := c.must("server.whoami", map[string]any{})
	need("server.whoami principal", who["principal"].(map[string]any), "kind", "transport", "display")
	for _, method := range []string{"client.list", "session.list_clients"} {
		cl := c.must(method, map[string]any{"session_id": sid})["clients"].([]any)[0].(map[string]any)
		need(method, cl, "client_id", "principal", "connected_at")
	}
	cr := c.must("block_creator.list", map[string]any{})["creators"].([]any)[0].(map[string]any)
	need("block_creator.list", cr, "name", "title", "description", "flavors", "api")
	need("block_creator.list flavor", cr["flavors"].([]any)[0].(map[string]any), "name", "flavor", "title", "description")

	// A terminal's process, as Rex describes one: no arguments past argv0,
	// last_exit null while it runs; and its size with each client's wish.
	tm := func(m string, args map[string]any) map[string]any {
		return c.must("block.method", map[string]any{"session_id": sid, "block_id": first, "method": m, "args": args})
	}
	pr := tm("process", map[string]any{})
	if v, ok := pr["last_exit"]; !ok || v != nil {
		t.Errorf("process last_exit: %v", pr)
	}
	for _, k := range []string{"foreground", "child"} {
		p, _ := pr[k].(map[string]any)
		if p == nil || p["user_id"] != float64(os.Getuid()) || p["name"] == nil || p["argv"] != nil {
			t.Errorf("process %s: %v", k, pr[k])
		}
	}
	tm("resize", map[string]any{"columns": 90, "rows": 30})
	sz := tm("size", map[string]any{})
	if d, _ := sz["desired"].([]any); len(d) != 1 || d[0].(map[string]any)["columns"] != 90.0 ||
		d[0].(map[string]any)["updated_at"] == nil {
		t.Errorf("size desired: %v", sz)
	}

	// new_block makes a detached block, leaving the view alone, and
	// move_block places it, naming the split it made.
	rev := c.must("session.view", map[string]any{"session_id": sid})["revision"]
	nb := c.must("session.new_block", map[string]any{"session_id": sid, "flavor": shellFlavor,
		"options": map[string]any{"command": []any{"sh"}}})
	if nb["block_id"] == nil || nb["revision"] != rev {
		t.Fatalf("session.new_block: %v (revision was %v)", nb, rev)
	}
	if d := c.must("session.describe_block", map[string]any{"session_id": sid, "block_id": nb["block_id"]}); d["block"] == nil {
		t.Fatalf("describe the new block: %v", d)
	}
	mv := c.must("session.move_block", map[string]any{"session_id": sid, "block_id": nb["block_id"], "anchor_block_id": first,
		"direction": "vertical"})
	if id, _ := mv["created_split_id"].(string); !strings.HasPrefix(id, "split:") || mv["revision"] == nil {
		t.Fatalf("session.move_block: %v", mv)
	}

	// Closing the last window ends the session, but still gives a revision.
	cw := c.must("session.close_window", map[string]any{"session_id": sid, "window_id": win["window_id"]})
	need("session.close_window", cw, "revision")
}

// awaitEvent reads until an event of this kind arrives, and gives its payload.
func (r *rex) awaitEvent(kind string) map[string]any {
	r.t.Helper()
	for {
		m := r.read()
		if m["type"] != "event" {
			continue
		}
		ev := m["payload"].(map[string]any)
		if ev["type"] == kind {
			p, _ := ev["payload"].(map[string]any)
			return p
		}
	}
}

// An action run from a command line: its prompt goes to every app (the
// first answer counts, the others' prompts end), its queued client actions
// come back in client_actions as Rex gives them, and rex.perform, which
// needs the caller to perform, fails.
func TestActionFromCommandLine(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "init.lua")
	os.WriteFile(cfgPath, []byte(`
rex.action{name = 'deploy', title = 'Deploy', run = function(ctx)
  local where = rex.ui.input{title = 'Where?'}
  rex.client.queue('client.copy', {what = where})
  rex.client.queue('client.tab.new')
  return where
end}
rex.action{name = 'now', title = 'Now', run = function() return rex.perform('client.copy', {}) end}
rex.action{name = 'queues', title = 'Queues', run = function() rex.client.queue('client.tab.new', {n = 1}); return 'q' end}
rex.action{name = 'queuefails', title = 'Queue Fails', run = function() rex.client.queue('client.tab.new'); error('no') end}
`), 0o600)
	_, url := startWith(t, Options{ConfigPath: cfgPath, StateDir: dir})
	app1 := connect(t, url, nil)
	app2 := connect(t, url, nil)
	cli := connect(t, url, map[string]any{"client": map[string]any{"name": "atlantis", "kind": "cli", "platform": "go"}})

	type reply struct{ p, e map[string]any }
	done := make(chan reply, 1)
	go func() {
		cli.next++
		id := fmt.Sprint(cli.next)
		cli.write(map[string]any{"type": "request", "id": id, "method": "client.action",
			"payload": map[string]any{"action": "deploy", "origin": "cli"}})
		for {
			m := cli.read()
			if m["type"] == "response" && m["id"] == id {
				p, _ := m["payload"].(map[string]any)
				e, _ := m["error"].(map[string]any)
				done <- reply{p, e}
				return
			}
		}
	}()
	first := app1.awaitEvent("client_prompt_requested")
	second := app2.awaitEvent("client_prompt_requested")
	if first["prompt"].(map[string]any)["title"] != "Where?" || first["call_id"] == second["call_id"] {
		t.Fatalf("prompts %v %v", first, second)
	}
	app2.next++
	app2.write(map[string]any{"type": "request", "id": fmt.Sprint(app2.next), "method": "client.reply",
		"payload": map[string]any{"call_id": second["call_id"], "result": map[string]any{"text": "prod"}}})
	if ended := app1.awaitEvent("client_prompt_ended"); ended["call_id"] != first["call_id"] {
		t.Fatalf("app1's prompt ended: %v", ended)
	}
	r := <-done
	if r.e != nil || r.p["result"] != "prod" {
		t.Fatalf("deploy: %v %v", r.p, r.e)
	}
	got, _ := json.Marshal(r.p["client_actions"])
	if string(got) != `[{"action":"client.copy","args":{"what":"prod"}},{"action":"client.tab.new"}]` {
		t.Fatalf("client_actions %s", got)
	}
	// An app gets its queued actions back too, as from Rex: it performs
	// them; the server doesn't ask it to. A failed action's are dropped.
	asked := false
	p, e := app1.serving("client.action", map[string]any{"action": "queues"}, func(string, map[string]any) map[string]any {
		asked = true
		return map[string]any{"result": nil}
	})
	got, _ = json.Marshal(p["client_actions"])
	if e != nil || asked || p["result"] != "q" || string(got) != `[{"action":"client.tab.new","args":{"n":1}}]` {
		t.Fatalf("an app's queue: %v %v asked=%v", p, e, asked)
	}
	if p, e := app1.call("client.action", map[string]any{"action": "queuefails"}); e["code"] != "internal" || p != nil {
		t.Fatalf("a failed action's queue: %v %v", p, e)
	}
	if _, e := cli.call("client.action", map[string]any{"action": "now"}); e["code"] != "internal" ||
		!strings.Contains(e["message"].(string), "rex.perform needs an app") {
		t.Fatalf("rex.perform from a command line: %v", e)
	}
}

// API revision 26: idempotency keys on the creating methods, as Rex has
// them (probed on Rex 0.1.0alpha2705).
func TestIdempotencyKeys(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	shell := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"sleep", "60"}}}}
	create := func(r *rex, label string, key any) (map[string]any, map[string]any) {
		return r.call("session.create", map[string]any{"label": label, "idempotency_key": key,
			"initial_windows": []any{map[string]any{"layout": shell}}})
	}
	sessions := func() int { return len(r.must("session.list", map[string]any{})["sessions"].([]any)) }

	// A failure isn't remembered.
	if _, e := r.call("session.create", map[string]any{"idempotency_key": "k1", "initial_windows": []any{
		map[string]any{"layout": map[string]any{"block": map[string]any{"flavor": "no.such.flavor"}}}}}); e == nil {
		t.Fatal("a bad flavor created")
	}
	first, e := create(r, "a", "k1")
	if e != nil {
		t.Fatal(e)
	}
	// The same key: the first response, nothing created, the body ignored;
	// from another connection of the same principal too.
	again, _ := create(r, "b-different", "k1")
	r2 := connect(t, url, nil)
	third, _ := create(r2, "c", "k1")
	if fmt.Sprint(again) != fmt.Sprint(first) || fmt.Sprint(third) != fmt.Sprint(first) || sessions() != 1 {
		t.Fatalf("replays: %v / %v / %v, %d sessions", first, again, third, sessions())
	}
	// No key: empty or null.
	create(r, "d", "")
	create(r, "e", nil)
	if sessions() != 3 {
		t.Fatalf("empty and null keys: %d sessions", sessions())
	}
	// Bad keys.
	if _, e := create(r, "f", strings.Repeat("k", 129)); e["code"] != "bad_request" ||
		!strings.Contains(fmt.Sprint(e["message"]), "idempotency_key is 129 bytes, and the limit is 128") {
		t.Fatalf("a long key: %v", e)
	}
	if _, e := create(r, "g", 5); e["code"] != "bad_request" || !strings.Contains(fmt.Sprint(e["message"]), "idempotency_key must be a string") {
		t.Fatalf("a number: %v", e)
	}
	if _, e := create(r, "h", strings.Repeat("k", 128)); e != nil {
		t.Fatalf("128 bytes: %v", e)
	}
	// Per method: the create's key makes a new window.
	sid := first["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	win := func(key string) map[string]any {
		return r.must("session.new_window", map[string]any{"session_id": sid, "idempotency_key": key, "layout": shell})
	}
	w1, w2, w3 := win("k1"), win("w"), win("w")
	if w1["window_id"] == w2["window_id"] || fmt.Sprint(w2) != fmt.Sprint(w3) {
		t.Fatalf("new_window: %v %v %v", w1, w2, w3)
	}
	blockOf := func(key string) any {
		return r.must("session.new_block", map[string]any{"session_id": sid, "idempotency_key": key,
			"flavor": shellFlavor, "options": map[string]any{"command": []any{"sleep", "60"}}})["block_id"]
	}
	if b1, b2 := blockOf("b"), blockOf("b"); b1 != b2 {
		t.Fatalf("new_block: %v %v", b1, b2)
	}
	// A replay says what the first call did, even once that has gone.
	r.must("session.destroy", map[string]any{"session_id": sid})
	if gone, _ := create(r, "again", "k1"); fmt.Sprint(gone) != fmt.Sprint(first) {
		t.Fatalf("after destroy: %v", gone)
	}
	// Below revision 26 the member is ignored, whatever it holds.
	old := connect(t, url, map[string]any{"api_revision": 25, "api_min_revision": 8})
	o1, e1 := create(old, "old", "k1")
	_, e2 := create(old, "old2", 5)
	if e1 != nil || e2 != nil || o1["session_id"] == first["session_id"] {
		t.Fatalf("revision 25: %v %v %v", o1, e1, e2)
	}
}

// API revision 27: a program a detect rule names gets a record while it's
// in the foreground, as Rex has it (probed on Rex 0.1.0alpha2705).
func TestDetectedPrograms(t *testing.T) {
	state, dir := t.TempDir(), realTempDir(t)
	ssh := filepath.Join(dir, "ssh")
	os.WriteFile(ssh, []byte("#!/bin/sh\nsleep 60\n"), 0o755)
	cfg := filepath.Join(state, "init.lua")
	rule := func(detect bool) string {
		return fmt.Sprintf(`rex.set("resume.trust.ssh", { command = { "ssh", rex.match.any }, flags = { ["-A"] = "keep", ["-v"] = "drop" }, detect = %v })`, detect)
	}
	os.WriteFile(cfg, []byte(rule(true)), 0o644)
	srv, url := startWith(t, Options{StateDir: state, ProgramResume: true, ConfigPath: cfg})
	r := connect(t, url, nil)
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"cwd": dir, "shell": "/bin/sh"}}}}}})
	sid := created["session_id"].(string)
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	records := func(r *rex) []any {
		return r.must("com.superlogical.terminal.program_resume_records", map[string]any{"session_id": sid,
			"block_id": block})["records"].([]any)
	}
	waitRecords := func(n int) []any {
		t.Helper()
		var recs []any
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if recs = records(r); len(recs) == n {
				return recs
			}
		}
		t.Fatalf("records: %v, want %d", recs, n)
		return nil
	}
	resumeEvent := func() map[string]any {
		t.Helper()
		for {
			if ev := r.event("block_event"); ev["name"] == "program_resume_changed" {
				return ev["payload"].(map[string]any)
			}
		}
	}
	time.Sleep(300 * time.Millisecond) // the shell's prompt
	typeText(r, sid, block, ssh+" -v -A devbox\r")
	rec := waitRecords(1)[0].(map[string]any)
	if rec["source"] != "detected" || rec["trusted"] != true || rec["rule"] != "ssh" || rec["chosen"] != true ||
		rec["program"] != "ssh" || fmt.Sprint(rec["command"]) != "[ssh -A devbox]" {
		t.Fatalf("detected: %v", rec)
	}
	if p := resumeEvent(); p["reason"] != "detected" || strings.Contains(fmt.Sprint(p), "devbox") {
		t.Fatalf("the event: %v", p)
	}
	// A client below revision 27 doesn't see source.
	old := connect(t, url, map[string]any{"api_revision": 26, "api_min_revision": 8})
	old.must("session.attach", map[string]any{"session_id": sid})
	if rec := records(old)[0].(map[string]any); rec["source"] != nil || rec["trusted"] != true {
		t.Fatalf("revision 26: %v", rec)
	}
	// Saved with the session as detected.
	snap := srv.snapshotForTest()
	if !strings.Contains(snap, `"detected":true`) || !strings.Contains(snap, `"argv":["ssh","-A","devbox"]`) {
		t.Fatalf("saved: %s", snap)
	}
	// It leaves the foreground: gone about 2 s later, owner_exited.
	quit := time.Now()
	r.must("com.superlogical.terminal.write", map[string]any{"session_id": sid, "block_id": block, "args": map[string]any{"data": "\x03"}})
	if p := resumeEvent(); p["reason"] != "owner_exited" || time.Since(quit) < 1500*time.Millisecond {
		t.Fatalf("after quitting (%v): %v", time.Since(quit), p)
	}
	waitRecords(0)
	// An argument the rule doesn't name: listed, not trusted, not chosen,
	// only the program's name.
	typeText(r, sid, block, ssh+" devbox ls\r")
	rec = waitRecords(1)[0].(map[string]any)
	if rec["untrusted_reason"] != "extra_argument" || rec["chosen"] != nil || rec["trusted"] != nil || fmt.Sprint(rec["command"]) != "[ssh]" {
		t.Fatalf("extra argument: %v", rec)
	}
	// detect turned off: gone at once, rules_changed.
	os.WriteFile(cfg, []byte(rule(false)), 0o644)
	srv.ReloadConfig()
	for p := resumeEvent(); p["reason"] != "rules_changed"; p = resumeEvent() {
	}
	if recs := records(r); len(recs) != 0 {
		t.Fatalf("after detect off: %v", recs)
	}
}

// snapshotForTest: what a save would write now, as JSON.
func (s *Server) snapshotForTest() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(s.snapshotLocked(false))
	return string(b)
}

// A restored shell starts as on Rex, its prompt on the first row of a
// clean screen; the old output is a scroll away, without the prompt the
// old shell was waiting at, and a restart after which nothing ran leaves
// one banner, listing the saves before.
func TestRestoreLooksLikeRex(t *testing.T) {
	state := t.TempDir()
	// sh, its prompt marked as a shell's (OSC 133).
	shell := filepath.Join(t.TempDir(), "marked-sh")
	os.WriteFile(shell, []byte("#!/bin/sh\nPS1=\"$(printf '\\033]133;A\\007$ \\033]133;B\\007')\"\nexport PS1\nexec /bin/sh -i\n"), 0o755)
	srv, url := startWith(t, Options{StateDir: state, Persist: true})
	r := connect(t, url, nil)
	created := r.must("session.create", map[string]any{"label": "work", "initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"shell": shell}}}}}})
	sid := created["session_id"].(string)
	block := asObj(created["initial_windows"].([]any)[0])["block_ids"].([]any)[0].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	r.must("com.superlogical.terminal.resize", map[string]any{"session_id": sid, "block_id": block, "args": map[string]any{"columns": 60, "rows": 10}})
	tk := r.must("data.connect", map[string]any{"session_id": sid, "block_id": block, "data_ref_id": "terminal"})["ticket"].(string)
	st, _ := openData(t, url, ticketHello(t, tk))
	waitScreen(t, r, sid, block, "$") // the first prompt, before typing
	typeText(r, sid, block, "echo marker 42\r")
	st.until(t, "marker 42\r\n")
	time.Sleep(200 * time.Millisecond) // the next prompt

	look := func(url string) (text string, row int) {
		t.Helper()
		c := connect(t, url, nil)
		c.must("session.attach", map[string]any{"session_id": sid})
		var vt string
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			text = c.must("com.superlogical.terminal.format", map[string]any{"session_id": sid, "block_id": block,
				"args": map[string]any{"trim": true, "unwrap": true}})["content"].(string)
			vt = c.must("com.superlogical.terminal.format", map[string]any{"session_id": sid, "block_id": block,
				"args": map[string]any{"format": "vt", "trim": true, "extra_cursor": true}})["content"].(string)
			if strings.HasSuffix(strings.TrimRight(text, "\n"), "$") {
				break // the new shell's prompt
			}
		}
		if m := regexp.MustCompile(`\x1b\[(\d+);(\d+)H$`).FindStringSubmatch(vt); m != nil {
			fmt.Sscan(m[1], &row)
		}
		return text, row
	}
	restart := func(old *Server) (*Server, string) {
		t.Helper()
		old.Close() // saves
		srv, url := startWith(t, Options{StateDir: state, Persist: true})
		srv.SetHostID(old.hostID)
		if n, err := srv.RestoreSessions(); err != nil || n != 1 {
			t.Fatalf("restored %d: %v", n, err)
		}
		return srv, url
	}

	srv2, url2 := restart(srv)
	text, row := look(url2)
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if row != 1 || len(lines) != 4 || lines[0] != "$ echo marker 42" || lines[1] != "marker 42" ||
		!strings.HasPrefix(lines[2], "── restored: the server restarted (saved ") || strings.Contains(lines[2], "earlier") || lines[3] != "$" {
		t.Fatalf("after a restart, cursor row %d:\n%s", row, text)
	}

	_, url3 := restart(srv2)
	text, row = look(url3)
	lines = strings.Split(strings.TrimRight(text, "\n"), "\n")
	if row != 1 || len(lines) != 4 || lines[1] != "marker 42" || !strings.Contains(lines[2], "; earlier ") || lines[3] != "$" {
		t.Fatalf("after another, nothing run between, cursor row %d:\n%s", row, text)
	}
}

func TestLastBanner(t *testing.T) {
	for _, c := range []struct {
		in, rest string
		times    []string
	}{
		{"out\r\n\x1b[0m\x1b[2m── restored: the server restarted (saved 2026-11-29 07:50) ──\x1b[0m\r\n", "out\r\n", []string{"2026-11-29 07:50"}},
		{"out\r\n── restored: the server restarted (saved A; earlier B, C, …) ──\r\n\x1b[0m", "out\r\n", []string{"A", "B", "C"}},
		{"── restored: the server restarted (saved A; resuming x) ──", "", []string{"A"}},
		{"── restored: the server restarted (saved A) ──\r\nran since\r\n", "── restored: the server restarted (saved A) ──\r\nran since\r\n", nil},
		{"plain\r\n", "plain\r\n", nil},
	} {
		rest, times := lastBanner(c.in)
		if rest != c.rest || !slices.Equal(times, c.times) {
			t.Errorf("%q: %q %q, want %q %q", c.in, rest, times, c.rest, c.times)
		}
	}
}

// Without prompt marks (OSC 133) the old prompt can't be told apart, but a
// restored shell that nothing was typed into has drawn only its prompt:
// restarts with nothing typed between leave one banner.
func TestRestoreWithoutPromptMarks(t *testing.T) {
	state := t.TempDir()
	// Not a login shell: a system's profile may add the marks.
	shell := filepath.Join(t.TempDir(), "plain-sh")
	os.WriteFile(shell, []byte("#!/bin/sh\nunset ENV PROMPT_COMMAND\nexec env PS1='$ ' /bin/sh -i\n"), 0o755)
	srv, url := startWith(t, Options{StateDir: state, Persist: true})
	r := connect(t, url, nil)
	created := r.must("session.create", map[string]any{"label": "work", "initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"shell": shell}}}}}})
	sid := created["session_id"].(string)
	block := asObj(created["initial_windows"].([]any)[0])["block_ids"].([]any)[0].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	tk := r.must("data.connect", map[string]any{"session_id": sid, "block_id": block, "data_ref_id": "terminal"})["ticket"].(string)
	st, _ := openData(t, url, ticketHello(t, tk))
	waitScreen(t, r, sid, block, "$")
	typeText(r, sid, block, "echo marker 42\r")
	st.until(t, "marker 42\r\n")
	time.Sleep(200 * time.Millisecond)

	restart := func(old *Server) (*Server, string) {
		t.Helper()
		old.Close()
		srv, url := startWith(t, Options{StateDir: state, Persist: true})
		srv.SetHostID(old.hostID)
		if n, err := srv.RestoreSessions(); err != nil || n != 1 {
			t.Fatalf("restored %d: %v", n, err)
		}
		return srv, url
	}
	screen := func(url string, typing string) string {
		t.Helper()
		c := connect(t, url, nil)
		c.must("session.attach", map[string]any{"session_id": sid})
		text := waitScreen(t, c, sid, block, "$")
		if typing != "" {
			typeText(c, sid, block, typing+"\r")
			text = waitScreen(t, c, sid, block, strings.TrimPrefix(typing, "echo ")+"\n$")
		}
		time.Sleep(100 * time.Millisecond)
		return text
	}
	srv, url = restart(srv)
	screen(url, "")
	srv, url = restart(srv)
	text := screen(url, "")
	if n := strings.Count(text, "restored: the server restarted"); n != 1 || !strings.Contains(text, "; earlier ") || !strings.Contains(text, "marker 42") {
		t.Fatalf("two restarts, nothing typed:\n%s", text)
	}
	// Once something is typed, the restored shell's screen is kept.
	screen(url, "echo after")
	srv, url = restart(srv)
	text = screen(url, "")
	if n := strings.Count(text, "restored: the server restarted"); n != 2 || strings.Index(text, "after") < strings.Index(text, "earlier") {
		t.Fatalf("a restart after typing:\n%s", text)
	}
	_ = srv
}

// waitScreen waits for a terminal's text (trimmed) to end with end, and
// returns it.
func waitScreen(t *testing.T, r *rex, sid, block, end string) string {
	t.Helper()
	var text string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(30 * time.Millisecond) {
		text = r.must("com.superlogical.terminal.format", map[string]any{"session_id": sid, "block_id": block,
			"args": map[string]any{"trim": true, "unwrap": true}})["content"].(string)
		if strings.HasSuffix(strings.TrimRight(text, "\n "), end) {
			return text
		}
	}
	t.Fatalf("waiting for the screen to end with %q:\n%s", end, text)
	return ""
}

// BROWSER in new terminals, as Rex sets rex-open: the server's choice
// (cmd/atlantis's defaultBrowser), before the block's own variables.
func TestTerminalBrowser(t *testing.T) {
	dir := realTempDir(t)
	out := filepath.Join(dir, "env")
	for _, browser := range []string{"atlantis-open", ""} {
		_, url := startWith(t, Options{Browser: browser})
		r := connect(t, url, nil)
		os.Remove(out)
		r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
			"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"cwd": dir,
				"command": []any{"/bin/sh", "-c", `printf '%s|%s' "${BROWSER-unset}" "${REX_BLOCK:+set}" > ` + out}}}}}}})
		var got []byte
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && len(got) == 0; time.Sleep(50 * time.Millisecond) {
			got, _ = os.ReadFile(out)
		}
		want := "atlantis-open|set"
		if browser == "" {
			want = os.Getenv("BROWSER")
			if want == "" {
				want = "unset"
			}
			want += "|set"
		}
		if string(got) != want {
			t.Errorf("Browser %q: %q, want %q", browser, got, want)
		}
	}
}

// A terminal comes back with the shell it was made with, named by path or
// found on PATH, as on Rex; one that's gone gives the server's.
func TestRestoreShell(t *testing.T) {
	dir := t.TempDir()
	fish := filepath.Join(dir, "fish")
	os.WriteFile(fish, []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(dir, "plain"), []byte("not a program"), 0o644)
	t.Setenv("PATH", dir)
	for _, c := range []struct{ saved, want string }{
		{"", "/bin/def"},
		{fish, fish},
		{"fish", "fish"},
		{"plain", "/bin/def"},       // not executable
		{"gone", "/bin/def"},        // not on PATH
		{dir + "/gone", "/bin/def"}, // removed
		{dir, "/bin/def"},           // a directory
	} {
		if got := restoreShell(c.saved, "/bin/def"); got != c.want {
			t.Errorf("restoreShell(%q): %q, want %q", c.saved, got, c.want)
		}
	}
}

// A terminal's env and path_prepend, as Rex has them (measured on Rex
// 1.0.2): env changes the server's environment, path_prepend goes before
// its PATH, the terminal's own (TERM, PWD, REX_*) win, and env, not
// path_prepend, comes back with a restored terminal.
func TestTerminalEnv(t *testing.T) {
	t.Setenv("ATL_GONE", "server's")
	t.Setenv("ATL_KEEP", "server's")
	dir := realTempDir(t)
	state := t.TempDir()
	out := filepath.Join(dir, "env")
	srv, url := startWith(t, Options{StateDir: state, Persist: true, Browser: "atlantis-open", Endpoint: "unix:///run/test.sock"})
	r := connect(t, url, nil)
	dump := `printf '%s|' "$ATL_NEW" "$ATL_NUM" "${ATL_GONE-unset}" "$ATL_KEEP" "$TERM" "$PWD" "$BROWSER" "${PATH%%:*}" "${REX_BLOCK:+set}" "$REX_BIN_DIR" "$REX_SERVER" > ` + out
	env := map[string]any{"ATL_NEW": "x y", "ATL_NUM": 42.5, "ATL_GONE": nil, "TERM": "dumb", "PWD": "/nope", "BROWSER": "mine", "REX_BLOCK": "no",
		"REX_BIN_DIR": "/nope", "REX_SERVER": "unix:///nope"}
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
		"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"cwd": dir, "shell": "/bin/sh",
			"env": env, "path_prepend": []any{"/p1", "/p2"}}}}}}})
	sid := created["session_id"].(string)
	block := asObj(created["initial_windows"].([]any)[0])["block_ids"].([]any)[0].(string)
	read := func() string {
		t.Helper()
		var got []byte
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && len(got) == 0; time.Sleep(50 * time.Millisecond) {
			got, _ = os.ReadFile(out)
		}
		os.Remove(out)
		return string(got)
	}
	r.must("session.attach", map[string]any{"session_id": sid})
	time.Sleep(300 * time.Millisecond)
	typeText(r, sid, block, dump+"\r")
	if got, want := read(), "x y|42.5|unset|server's|xterm-256color|"+dir+"|mine|/p1|set|"+binDir+"|unix:///run/test.sock|"; got != want {
		t.Errorf("env:\n got %q\nwant %q", got, want)
	}
	if snap := srv.snapshotForTest(); !strings.Contains(snap, `"ATL_GONE":null`) || !strings.Contains(snap, `"ATL_NUM":"42.5"`) || strings.Contains(snap, "/p1") {
		t.Errorf("saved: %s", snap)
	}

	srv.Close()
	srv2, url2 := startWith(t, Options{StateDir: state, Persist: true})
	srv2.SetHostID(srv.hostID)
	if n, err := srv2.RestoreSessions(); err != nil || n != 1 {
		t.Fatalf("restored %d: %v", n, err)
	}
	r2 := connect(t, url2, nil)
	r2.must("session.attach", map[string]any{"session_id": sid})
	time.Sleep(300 * time.Millisecond)
	typeText(r2, sid, block, dump+"\r")
	if got := read(); !strings.HasPrefix(got, "x y|42.5|unset|server's|xterm-256color|") || strings.Contains(got, "|/p1|") {
		t.Errorf("restored env (path_prepend not kept): %q", got)
	}

	for _, c := range []struct {
		env  any
		want string
	}{
		{map[string]any{"A=B": "x"}, `env variable name "A=B" must not contain =`},
		{map[string]any{"": "x"}, "env has a variable with an empty name"},
		{map[string]any{"A": "x\x00y"}, "env A value must not contain a NUL byte"},
		{map[string]any{"A": true}, "env A must be a string, a number, or null or false to remove it, got true"},
		{map[string]any{"A": []any{"x"}}, "env A must be a string, a number, or null or false to remove it, got an array"},
	} {
		_, err := r2.call("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{
			"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"env": c.env}}}}}})
		if msg, _ := err["message"].(string); !strings.Contains(msg, c.want) {
			t.Errorf("env %v: %v, want %q", c.env, err, c.want)
		}
	}
}

func TestTermEnvApply(t *testing.T) {
	t.Setenv("PATH", "/srv/bin")
	s := func(v string) *string { return &v }
	for _, c := range []struct {
		te         termEnv
		prepend    []string
		set, unset string
	}{
		{termEnv{"A": s("1"), "B": nil}, nil, "A=1", "B"},
		{nil, []string{"/p1", "/p2"}, "PATH=/p1:/p2:/srv/bin", ""},
		{termEnv{"PATH": s("/env")}, []string{"/p"}, "PATH=/p:/env", ""},
		{termEnv{"PATH": nil}, []string{"/p"}, "PATH=/p", ""},
		{termEnv{"PATH": nil}, nil, "", "PATH"},
	} {
		set, unset := c.te.apply(c.prepend)
		if strings.Join(set, " ") != c.set || strings.Join(unset, " ") != c.unset {
			t.Errorf("%v + %v: set %q unset %q, want %q %q", c.te, c.prepend, set, unset, c.set, c.unset)
		}
	}
}
