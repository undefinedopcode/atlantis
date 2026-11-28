package server

import (
	"context"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// heard is a session or client event a watcher heard: its type, and its
// payload.
type heard struct {
	typ string
	p   map[string]any
}

// happened: what a watcher has heard since the last look, terminals' own
// block events left out. A request answered after the change has every
// event the change sent before it.
func happened(r *rex) []heard {
	r.t.Helper()
	r.must("server.version", map[string]any{})
	var out []heard
	for _, m := range r.events {
		p := m["payload"].(map[string]any)
		typ, pl := p["type"].(string), asObj(p["payload"])
		if typ == "session_event" {
			ev := asObj(pl["event"])
			typ, pl = ev["type"].(string), asObj(ev["payload"])
		}
		if typ == "block_event" {
			continue
		}
		out = append(out, heard{typ, pl})
	}
	r.events = nil
	return out
}

func types(hs []heard) string {
	var out []string
	for _, h := range hs {
		s := h.typ
		if r, ok := h.p["reason"]; ok {
			s += ":" + r.(string)
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func expect(t *testing.T, what string, got []heard, want string) {
	t.Helper()
	if types(got) != want {
		t.Fatalf("%s:\n got %s\nwant %s", what, types(got), want)
	}
}

// The structural events, as Rex sends them: what a change made, closed and
// renamed, before its view change; block_closed after it, but for
// close_layer's.
func TestStructureEvents(t *testing.T) {
	_, url := start(t)
	w := connect(t, url, nil)
	w.must("session.attach_all", map[string]any{"event_scope": "all"})
	app := connect(t, url, nil)
	appID := app.welcome["client"].(map[string]any)["id"]
	created := app.must("session.create", map[string]any{"label": "s"})
	sid := created["session_id"].(string)
	first := asObj(created["initial_windows"].([]any)[0])["window_id"]
	happened(w)
	app.must("session.attach", map[string]any{"session_id": sid})
	hs := happened(w)
	expect(t, "attach", hs, "client_connected")
	if hs[0].p["client_id"] != appID || hs[0].p["principal"] == nil || hs[0].p["connected_at"] == nil {
		t.Fatalf("client_connected %v", hs[0].p)
	}

	r := app.must("session.new_window", map[string]any{"session_id": sid, "label": "two", "layout": catShell})
	win, blk := r["window_id"], r["block_ids"].([]any)[0]
	hs = happened(w)
	expect(t, "new_window", hs, "block_created block_owner_changed:create window_created active_window_changed session_view_changed")
	if hs[0].p["block_id"] != blk || hs[1].p["owner"] != appID || hs[2].p["window_id"] != win || hs[2].p["label"] != "two" || hs[3].p["window_id"] != win {
		t.Fatalf("new_window: %v", hs)
	}
	app.must("session.set_window_label", map[string]any{"session_id": sid, "window_id": win, "label": "three"})
	hs = happened(w)
	expect(t, "relabel", hs, "window_label_changed session_view_changed")
	if hs[0].p["label"] != "three" {
		t.Fatalf("relabel: %v", hs)
	}
	app.must("session.set_window_label", map[string]any{"session_id": sid, "window_id": win, "label": "three"})
	expect(t, "the same label", happened(w), "")
	app.must("session.focus_window", map[string]any{"session_id": sid, "window_id": first})
	hs = happened(w)
	expect(t, "focus_window", hs, "active_window_changed session_view_changed")
	if hs[0].p["window_id"] != first {
		t.Fatalf("focus: %v", hs)
	}
	nb := app.must("session.new_block", map[string]any{"session_id": sid, "flavor": shellFlavor})["block_id"]
	hs = happened(w)
	expect(t, "new_block (no view change)", hs, "block_created block_owner_changed:create")
	if hs[0].p["block_id"] != nb {
		t.Fatalf("new_block: %v", hs)
	}
	layer := app.must("session.new_layer", map[string]any{"session_id": sid, "window_id": first,
		"bounds": []any{0.1, 0.1, 0.5, 0.5}, "layout": catShell})["layer_id"]
	happened(w)
	app.must("session.close_layer", map[string]any{"session_id": sid, "layer_id": layer})
	expect(t, "close_layer", happened(w), "block_closed session_view_changed")

	// An undoable close: nothing closed yet; the undo puts it back, and the
	// caller takes its blocks again.
	app.must("session.close_window", map[string]any{"session_id": sid, "window_id": win, "undoable": true})
	expect(t, "undoable close", happened(w), "window_closed session_view_changed")
	app.must("client.undo_close", map[string]any{})
	hs = happened(w)
	expect(t, "undo", hs, "window_created active_window_changed session_view_changed block_owner_changed:take session_view_changed")
	if hs[3].p["previous"] != nil || hs[3].p["owner"] != appID {
		t.Fatalf("taken back: %v", hs[3].p)
	}
	app.must("session.close_window", map[string]any{"session_id": sid, "window_id": win})
	hs = happened(w)
	expect(t, "close_window", hs, "window_closed active_window_changed session_view_changed block_closed")
	if hs[1].p["window_id"] != first || hs[3].p["block_id"] != blk {
		t.Fatalf("close: %v", hs)
	}
	app.must("session.close_window", map[string]any{"session_id": sid, "window_id": first})
	hs = happened(w)
	expect(t, "the last window", hs, "window_closed active_window_changed session_view_changed block_closed")
	if _, ok := hs[1].p["window_id"]; ok {
		t.Fatalf("no window is active: %v", hs[1].p)
	}

	// Moved to another session: closed here, created there.
	r = app.must("session.new_window", map[string]any{"session_id": sid, "layout": catShell})
	win = r["window_id"]
	other := app.must("session.create", map[string]any{"label": "other"})["session_id"].(string)
	app.must("session.attach", map[string]any{"session_id": other})
	happened(w)
	app.must("session.transfer_window", map[string]any{"session_id": sid, "window_id": win, "to_session_id": other})
	expect(t, "transfer", happened(w), "window_closed active_window_changed session_view_changed block_closed "+
		"block_created block_owner_changed:create window_created session_view_changed")

	// Destroyed: its clients leave, its blocks close, then it goes.
	app.must("session.destroy", map[string]any{"session_id": other})
	hs = happened(w)
	expect(t, "destroy", hs, "client_disconnected session_view_changed block_closed block_closed session_destroyed")
}

// Ownership changes say who had the block, who has it now, and why.
func TestOwnerReasons(t *testing.T) {
	_, url := start(t)
	w := connect(t, url, nil)
	w.must("session.attach_all", map[string]any{"event_scope": "all"})
	p, q := connect(t, url, nil), connect(t, url, nil)
	pID, qID := p.welcome["client"].(map[string]any)["id"], q.welcome["client"].(map[string]any)["id"]
	sid := p.must("session.create", map[string]any{"label": "s"})["session_id"].(string)
	p.must("session.attach", map[string]any{"session_id": sid})
	q.must("session.attach", map[string]any{"session_id": sid})
	blk := p.must("session.new_window", map[string]any{"session_id": sid, "layout": catShell})["block_ids"].([]any)[0]
	happened(w)
	q.must("session.own_block", map[string]any{"session_id": sid, "block_ids": []any{blk}, "mode": "take"})
	hs := happened(w)
	expect(t, "take", hs, "block_owner_changed:take session_view_changed")
	if hs[0].p["owner"] != qID || hs[0].p["previous"] != pID {
		t.Fatalf("take: %v", hs[0].p)
	}
	p.must("session.own_block", map[string]any{"session_id": sid, "block_ids": []any{blk}, "mode": "request"})
	expect(t, "request of an owned block", happened(w), "")
	q.must("session.disown_block", map[string]any{"session_id": sid, "block_ids": []any{blk}})
	hs = happened(w)
	expect(t, "disown, to the next in line", hs, "block_owner_changed:disown session_view_changed")
	if hs[0].p["owner"] != pID || hs[0].p["previous"] != qID {
		t.Fatalf("disown: %v", hs[0].p)
	}
	p.must("session.detach", map[string]any{"session_id": sid})
	hs = happened(w)
	expect(t, "detach", hs, "block_owner_changed:disconnect session_view_changed client_disconnected")
	if hs[0].p["previous"] != pID || hs[0].p["owner"] != nil || hs[2].p["client_id"] != pID {
		t.Fatalf("detach: %v", hs)
	}
}

// An attached app whose connection drops is lost to its sessions, and back
// when it resumes; a command line's end is its leaving.
func TestConnectionEvents(t *testing.T) {
	_, url := start(t)
	w := connect(t, url, nil)
	w.must("session.attach_all", map[string]any{"event_scope": "all"})
	app := connect(t, url, nil)
	appID, token := app.welcome["client"].(map[string]any)["id"], app.welcome["client"].(map[string]any)["reconnect_token"]
	sid := app.must("session.create", map[string]any{"label": "s"})["session_id"].(string)
	app.must("session.attach", map[string]any{"session_id": sid})
	app.must("session.new_window", map[string]any{"session_id": sid, "layout": catShell})
	happened(w)
	app.conn.CloseNow()
	var hs []heard
	for deadline := time.Now().Add(3 * time.Second); len(hs) < 3 && time.Now().Before(deadline); {
		hs = append(hs, happened(w)...)
		time.Sleep(20 * time.Millisecond)
	}
	expect(t, "lost", hs, "client_connection_changed block_owner_changed:lost session_view_changed")
	if hs[0].p["client_id"] != appID || hs[0].p["connection_state"] != "lost" || hs[0].p["connection_lost_at"] == nil {
		t.Fatalf("lost: %v", hs[0].p)
	}
	back := connect(t, url, map[string]any{"reconnect_token": token})
	if back.welcome["client"].(map[string]any)["id"] != appID {
		t.Fatalf("not resumed: %v", back.welcome)
	}
	hs = happened(w)
	expect(t, "back", hs, "client_connection_changed block_owner_changed:restore session_view_changed")
	if hs[0].p["connection_state"] != "connected" || hs[0].p["connection_lost_at"] != nil {
		t.Fatalf("back: %v", hs[0].p)
	}

	cli := connect(t, url, map[string]any{"client": map[string]any{"name": "atlantis", "kind": "cli"}})
	cliID := cli.welcome["client"].(map[string]any)["id"]
	cli.must("session.attach", map[string]any{"session_id": sid})
	cli.conn.CloseNow()
	hs = nil
	for deadline := time.Now().Add(3 * time.Second); !slices.ContainsFunc(hs, func(h heard) bool { return h.typ == "client_left" }) && time.Now().Before(deadline); {
		hs = append(hs, happened(w)...)
		time.Sleep(20 * time.Millisecond)
	}
	expect(t, "a command line", hs, "client_joined client_connected client_disconnected client_left")
	for _, h := range hs {
		if h.p["client_id"] != nil && h.p["client_id"] != cliID {
			t.Fatalf("not the command line's: %v", h)
		}
	}
}

// client_performed tells listeners how each client.perform went; one too
// large to send fails as too_large, never sent.
func TestClientPerformed(t *testing.T) {
	_, url := start(t)
	w := connect(t, url, nil)
	w.must("session.attach_all", map[string]any{"event_scope": "all"})
	ui := connect(t, url, map[string]any{"client": map[string]any{"name": "ui", "kind": "app"}})
	uiID := ui.welcome["client"].(map[string]any)["id"]
	ui.must("client.keymap", map[string]any{"actions": []any{
		map[string]any{"name": "t.ok", "kind": "client", "title": "OK"},
		map[string]any{"name": "t.no", "kind": "client", "title": "No"},
		map[string]any{"name": "t.slow", "kind": "client", "title": "Slow"}}})
	asker := connect(t, url, nil)
	askerID := asker.welcome["client"].(map[string]any)["id"]
	happened(w)
	perform := func(action string, args map[string]any, answer func(call map[string]any)) map[string]any {
		done := make(chan map[string]any, 1)
		go func() {
			p, e := asker.call("client.perform", map[string]any{"client_id": uiID, "action": action, "args": args, "timeout_ms": 300})
			if e != nil {
				p = map[string]any{"error": e}
			}
			done <- p
		}()
		if answer != nil {
			for {
				m := ui.read()
				if m["type"] == "event" && m["payload"].(map[string]any)["type"] == "client_perform_requested" {
					answer(m["payload"].(map[string]any)["payload"].(map[string]any))
					break
				}
			}
		}
		return <-done
	}
	got := func() map[string]any {
		t.Helper()
		var hs []heard
		for deadline := time.Now().Add(3 * time.Second); len(hs) == 0 && time.Now().Before(deadline); {
			hs = happened(w)
		}
		if types(hs) != "client_performed" {
			t.Fatalf("heard %s", types(hs))
		}
		p := hs[0].p
		if p["client_id"] != uiID || asObj(p["requester"])["client_id"] != askerID || asObj(p["requester"])["principal"] == nil {
			t.Fatalf("client_performed %v", p)
		}
		return p
	}
	perform("t.ok", nil, func(call map[string]any) {
		if asObj(call["requester"])["principal"] == nil {
			t.Errorf("the request has no principal: %v", call)
		}
		ui.write(map[string]any{"type": "request", "id": "r1", "method": "client.reply", "payload": map[string]any{"call_id": call["call_id"], "result": nil}})
	})
	if p := got(); p["outcome"] != "performed" || p["action"] != "t.ok" || p["error"] != nil {
		t.Fatalf("performed: %v", p)
	}
	perform("t.no", nil, func(call map[string]any) {
		ui.write(map[string]any{"type": "request", "id": "r2", "method": "client.reply", "payload": map[string]any{"call_id": call["call_id"],
			"error": map[string]any{"code": "refused", "message": "no thanks"}}})
	})
	if p := got(); p["outcome"] != "refused" || asObj(p["error"])["message"] != "no thanks" {
		t.Fatalf("refused: %v", p)
	}
	r := perform("t.slow", nil, nil)
	if e := asObj(r["error"]); e["code"] != "timeout" || e["message"] != "ui did not answer within 300ms" {
		t.Fatalf("timeout: %v", r)
	}
	if p := got(); p["outcome"] != "timeout" {
		t.Fatalf("timeout: %v", p)
	}
	r = perform("t.nope", nil, nil)
	if e := asObj(r["error"]); e["code"] != "not_supported" || e["message"] != `ui does not offer "t.nope"` {
		t.Fatalf("not offered: %v", r)
	}
	if p := got(); p["outcome"] != "refused" || asObj(p["error"])["code"] != "not_supported" {
		t.Fatalf("not offered: %v", p)
	}
	// Each < is six bytes once the server encodes it: small enough to ask
	// (sent as it is, not as Go would encode it), too large to send.
	asker.next++
	raw := `{"type":"request","id":"big","method":"client.perform","payload":{"client_id":"` + uiID.(string) +
		`","action":"t.ok","args":{"s":"` + strings.Repeat("<", 200_000) + `"}}}`
	if err := asker.conn.Write(context.Background(), websocket.MessageText, []byte(raw)); err != nil {
		t.Fatal(err)
	}
	for r = nil; r == nil; {
		if m := asker.read(); m["type"] == "response" && m["id"] == "big" {
			r = map[string]any{"error": m["error"]}
		}
	}
	if e := asObj(r["error"]); e["code"] != "too_large" || !strings.HasPrefix(e["message"].(string), `cannot ask ui to perform "t.ok": the event is too large for one control message: `) {
		t.Fatalf("too large: %v", r)
	}
	if p := got(); p["outcome"] != "failed" || asObj(p["error"])["code"] != "too_large" {
		t.Fatalf("too large: %v", p)
	}
}

// An event too large to send is event_dropped in its place, with its seq;
// a client from before API revision 18 gets nothing; the connections stay.
func TestEventDropped(t *testing.T) {
	_, url := start(t)
	w := connect(t, url, nil)
	w.must("session.attach_all", map[string]any{"event_scope": "all"})
	old := connect(t, url, map[string]any{"api_revision": 17, "api_min_revision": 8})
	old.must("session.attach_all", map[string]any{"event_scope": "all"})
	big := connect(t, url, nil)
	happened(w)
	happened(old)
	// client_changed repeats the label in full.
	big.must("client.set_label", map[string]any{"label": strings.Repeat("x", maxMessage-300)})
	big.must("client.set_label", map[string]any{"label": "small"})
	hs := happened(w)
	if types(hs) != "event_dropped client_changed" {
		t.Fatalf("heard %s", types(hs))
	}
	if p := hs[0].p; p["event_type"] != "client_changed" || p["session_id"] != nil || p["size"].(float64) < float64(maxMessage-300) {
		t.Fatalf("event_dropped %v", p)
	}
	if hs := happened(old); types(hs) != "client_changed" {
		t.Fatalf("the old client heard %s", types(hs))
	}

	// A block event names the block, its creator and the event.
	sid := big.must("session.create", map[string]any{"label": "s"})["session_id"].(string)
	big.must("session.attach", map[string]any{"session_id": sid})
	happened(w)
	if p := droppedEvent("session_event", map[string]any{"session_id": sid, "event": object{"type": "block_event",
		"payload": object{"block_id": "block:b", "creator_name": terminalCreator, "name": "title_changed", "payload": object{}}}}); p["event_type"] != "block_event" ||
		p["session_id"] != sid || p["block_id"] != "block:b" || p["creator_name"] != terminalCreator || p["block_event_name"] != "title_changed" {
		t.Fatalf("a block event dropped: %v", p)
	}
}

// A program's listening port shows in ports, and ports_changed tells it
// coming and going, though the program writes nothing.
func TestPortsChanged(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ports are listed only on Linux")
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	_, url := start(t)
	r := connect(t, url, nil)
	code := "import socket,time;s=socket.socket();s.bind(('127.0.0.1',0));s.listen();time.sleep(1.5);s.close();time.sleep(30)"
	created := r.must("session.create", map[string]any{"label": "p", "initial_windows": []any{map[string]any{"layout": map[string]any{"block": map[string]any{
		"flavor": shellFlavor, "options": map[string]any{"command": []any{py, "-c", code}}}}}}})
	sid := created["session_id"].(string)
	blk := asObj(created["initial_windows"].([]any)[0])["block_ids"].([]any)[0]
	r.must("session.attach", map[string]any{"session_id": sid})
	portsOf := func(p map[string]any) []any { return p["ports"].([]any) }
	next := func() map[string]any {
		t.Helper()
		for {
			ev := r.event("block_event")
			if ev["name"] == "ports_changed" && ev["block_id"] == blk {
				return asObj(ev["payload"])
			}
		}
	}
	opened := next()
	if len(portsOf(opened)) != 1 || opened["status"] != "ok" {
		t.Fatalf("opened: %v", opened)
	}
	port := asObj(portsOf(opened)[0])
	procs := opened["processes"].([]any)
	if port["address"] != "127.0.0.1" || port["protocol"] != "tcp" || port["first_seen_at"] == nil ||
		len(procs) != 1 || asObj(procs[0])["pid"] != port["pid"] || asObj(procs[0])["script"] != nil {
		t.Fatalf("opened: %v", opened)
	}
	asked := r.must(terminalCreator+".ports", map[string]any{"session_id": sid, "block_id": blk})
	if len(portsOf(asked)) != 1 || asObj(portsOf(asked)[0])["port"] != port["port"] || asObj(portsOf(asked)[0])["first_seen_at"] != port["first_seen_at"] {
		t.Fatalf("ports: %v", asked)
	}
	if closed := next(); len(portsOf(closed)) != 0 || len(closed["processes"].([]any)) != 0 {
		t.Fatalf("closed: %v", closed)
	}
}
