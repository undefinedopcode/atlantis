package server

import (
	"testing"
	"time"

	"github.com/coder/websocket"
)

var catShell = map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{"command": []any{"cat"}}}}

func windowsOf(r *rex, sid string) []map[string]any {
	var out []map[string]any
	ws, _ := r.must("session.view", map[string]any{"session_id": sid})["windows"].([]any) // left out when none
	for _, w := range ws {
		out = append(out, w.(map[string]any))
	}
	return out
}

// splitOf finds a split by ID in a window's tiled layout.
func splitOf(w map[string]any, id string) map[string]any {
	var find func(n map[string]any) map[string]any
	find = func(n map[string]any) map[string]any {
		sp, _ := n["split"].(map[string]any)
		if sp == nil {
			return nil
		}
		if sp["split_id"] == id {
			return sp
		}
		if f := find(sp["before"].(map[string]any)); f != nil {
			return f
		}
		return find(sp["after"].(map[string]any))
	}
	return find(w["layers"].([]any)[0].(map[string]any)["layout"].(map[string]any))
}

// Closing with undoable holds what closed; client.undo_close puts it back
// as it was, with its program (and screen) still there.
func TestUndoClose(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "session", "attach_session_ids": []any{}})
	sid := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	w1 := windowsOf(r, sid)[0]
	a := w1["focused_block_id"].(string)
	split := r.must("session.new_split", map[string]any{"session_id": sid, "anchor_id": a, "direction": "horizontal",
		"side": "after", "focus": true, "layout": catShell})
	b, splitID := split["block_ids"].([]any)[0].(string), split["split_ids"].([]any)[0].(string)

	// Something on b's screen, to see it survive.
	tk := r.must("data.connect", map[string]any{"session_id": sid, "block_id": b, "data_ref_id": "terminal"})["ticket"].(string)
	st, _ := openData(t, url, ticketHello(t, tk))
	typeText(r, sid, b, "KEEP_ME\r")
	st.until(t, "KEEP_ME")

	// A held close: out of the view, its stream ended as for a close.
	cl := r.must("block.close", map[string]any{"session_id": sid, "block_id": b, "undoable": true})
	if cl["block_id"] != b {
		t.Fatalf("block.close: %v", cl)
	}
	if code, _ := closeCode(t, st.conn); code != statusBlockGone {
		t.Fatalf("the held block's stream closed %d", code)
	}
	if w := windowsOf(r, sid)[0]; splitOf(w, splitID) != nil || w["focused_block_id"] != a {
		t.Fatalf("view after the close: %v", w)
	}
	if _, e := r.call("session.describe_block", map[string]any{"session_id": sid, "block_id": b}); e["code"] != "not_found" {
		t.Fatalf("a held block is not found: %v", e)
	}

	// Undone: back in its split, focused, owned by the caller.
	un := r.must("client.undo_close", map[string]any{})
	if un["session_id"] != sid || un["window_id"] != w1["window_id"] || un["block_id"] != b {
		t.Fatalf("undo: %v", un)
	}
	w := windowsOf(r, sid)[0]
	if sp := splitOf(w, splitID); sp == nil || sp["after"].(map[string]any)["block_id"] != b || w["focused_block_id"] != b {
		t.Fatalf("view after the undo: %v", w)
	}
	tk = r.must("data.connect", map[string]any{"session_id": sid, "block_id": b, "data_ref_id": "terminal"})["ticket"].(string)
	st, _ = openData(t, url, ticketHello(t, tk))
	st.until(t, "KEEP_ME")
	if _, e := r.call("client.undo_close", map[string]any{}); e["code"] != "not_found" {
		t.Fatalf("nothing left to undo: %v", e)
	}
	if _, e := r.call("client.undo_close", map[string]any{"client_id": "client:x"}); e["code"] != "bad_request" {
		t.Fatalf("client_id: %v", e)
	}

	// A window: back at its place, active.
	w2 := r.must("session.new_window", map[string]any{"session_id": sid, "layout": catShell})["window_id"].(string)
	r.must("session.focus_window", map[string]any{"session_id": sid, "window_id": w1["window_id"]})
	r.must("session.close_window", map[string]any{"session_id": sid, "window_id": w2, "undoable": true})
	if len(windowsOf(r, sid)) != 1 {
		t.Fatal("the held window is still in the view")
	}
	if un := r.must("client.undo_close", map[string]any{}); un["window_id"] != w2 {
		t.Fatalf("undo the window: %v", un)
	}
	if ws := windowsOf(r, sid); len(ws) != 2 || ws[1]["window_id"] != w2 ||
		r.must("session.view", map[string]any{"session_id": sid})["active_window_id"] != w2 {
		t.Fatalf("the window back: %v", ws)
	}

	// A close without undoable can't be undone.
	r.must("session.close_window", map[string]any{"session_id": sid, "window_id": w2})
	if _, e := r.call("client.undo_close", map[string]any{}); e["code"] != "not_found" {
		t.Fatalf("an ordinary close was undone: %v", e)
	}

	// Its place gone (the pane beside it closed): back in a new window.
	r.must("block.close", map[string]any{"session_id": sid, "block_id": b, "undoable": true})
	r.must("block.close", map[string]any{"session_id": sid, "block_id": a})
	if v := r.must("session.view", map[string]any{"session_id": sid}); v["windows"] != nil {
		t.Fatalf("a session holding a close stays, emptied: %v", v)
	}
	un = r.must("client.undo_close", map[string]any{})
	if ws := windowsOf(r, sid); len(ws) != 1 || ws[0]["window_id"] == w1["window_id"] || un["block_id"] != b {
		t.Fatalf("back in a new window: %v %v", un, ws)
	}
}

// A held close is freed when its time runs out: block_closed then, and no
// undo.
func TestUndoExpires(t *testing.T) {
	old := holdFor
	holdFor = 150 * time.Millisecond
	t.Cleanup(func() { holdFor = old })
	_, url := start(t)
	r := connect(t, url, nil)
	sid := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	a := windowsOf(r, sid)[0]["focused_block_id"].(string)
	b := r.must("session.new_split", map[string]any{"session_id": sid, "anchor_id": a, "direction": "horizontal", "side": "after",
		"layout": catShell})["block_ids"].([]any)[0].(string)
	start := time.Now()
	r.must("block.close", map[string]any{"session_id": sid, "block_id": b, "undoable": true})
	if ev := r.event("block_closed"); ev["block_id"] != b || time.Since(start) < 100*time.Millisecond {
		t.Fatalf("block_closed %v after %v", ev, time.Since(start))
	}
	if _, e := r.call("client.undo_close", map[string]any{}); e["code"] != "not_found" {
		t.Fatalf("an expired close was undone: %v", e)
	}
}

// Destroying a session with undoable hides it; undoing brings it back at
// its place in the list, attached to no one.
func TestUndoDestroy(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "session", "attach_session_ids": []any{}})
	var ids []string
	for i := 0; i < 3; i++ {
		ids = append(ids, r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})["session_id"].(string))
	}
	sid := ids[1]
	r.must("session.attach", map[string]any{"session_id": sid})
	win := windowsOf(r, sid)[0]
	r.must("session.destroy", map[string]any{"session_id": sid, "undoable": true})
	if ev := r.event("session_destroyed"); ev["session_id"] != sid {
		t.Fatalf("session_destroyed: %v", ev)
	}
	if len(r.must("session.list", map[string]any{})["sessions"].([]any)) != 2 {
		t.Fatal("a hidden session is listed")
	}
	un := r.must("client.undo_close", map[string]any{})
	if un["session_id"] != sid || un["window_id"] != win["window_id"] || un["block_id"] != win["focused_block_id"] {
		t.Fatalf("undo the destroy: %v", un)
	}
	// (After the three from creating them.)
	for i := 0; ; i++ {
		if ev := r.event("session_created"); ev["session"].(map[string]any)["session_id"] == sid {
			break
		} else if i == 3 {
			t.Fatalf("no session_created for the undone destroy: %v", ev)
		}
	}
	list := r.must("session.list", map[string]any{})["sessions"].([]any)
	if len(list) != 3 || list[1].(map[string]any)["session_id"] != sid {
		t.Fatalf("back at its place: %v", list)
	}
	if _, e := r.call("session.view", map[string]any{"session_id": sid}); e["code"] != "conflict" {
		t.Fatalf("no one is attached to it again: %v", e)
	}
	r.must("session.attach", map[string]any{"session_id": sid})
	if ws := windowsOf(r, sid); len(ws) != 1 || ws[0]["window_id"] != win["window_id"] {
		t.Fatalf("its windows: %v", ws)
	}
}

// Focus history: back to where focus was, a step at a time with a cursor.
func TestFocusHistory(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	sid := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	a := windowsOf(r, sid)[0]["focused_block_id"].(string)
	newPane := func(anchor string) string {
		return r.must("session.new_split", map[string]any{"session_id": sid, "anchor_id": anchor, "direction": "horizontal", "side": "after",
			"focus": true, "layout": catShell})["block_ids"].([]any)[0].(string)
	}
	b := newPane(a)
	c := newPane(b) // history: c, b, a

	back := r.must("focus_history.reverse", map[string]any{})
	if back["reversed"] != true || back["block_id"] != b || back["session_id"] != sid {
		t.Fatalf("back one: %v", back)
	}
	// Without the cursor, back again is forward to c (b is newest now).
	if again := r.must("focus_history.reverse", map[string]any{}); again["block_id"] != c {
		t.Fatalf("back again: %v", again)
	}
	// With it, a walk: b, then a, then nothing.
	first := r.must("focus_history.reverse", map[string]any{})
	second := r.must("focus_history.reverse", map[string]any{"cursor": first["cursor"]})
	if first["block_id"] != b || second["block_id"] != a {
		t.Fatalf("walk: %v then %v", first, second)
	}
	if end := r.must("focus_history.reverse", map[string]any{"cursor": second["cursor"]}); end["reversed"] != false ||
		end["block_id"] != nil {
		t.Fatalf("end of the walk: %v", end)
	}
	if none := r.must("focus_history.reverse", map[string]any{"window_id": "window:elsewhere"}); none["reversed"] != false {
		t.Fatalf("no block in that window: %v", none)
	}
	// A closed block is skipped.
	r.must("block.close", map[string]any{"session_id": sid, "block_id": c})
	r.must("session.focus_block", map[string]any{"session_id": sid, "block_id": b})
	if back := r.must("focus_history.reverse", map[string]any{}); back["block_id"] != a {
		t.Fatalf("past the closed block: %v", back)
	}
}

// disown_block hands a block to the next client in line, or to no one.
func TestDisownBlock(t *testing.T) {
	_, url := start(t)
	one, two := connect(t, url, nil), connect(t, url, nil)
	sid := one.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})["session_id"].(string)
	one.must("session.attach", map[string]any{"session_id": sid})
	two.must("session.attach", map[string]any{"session_id": sid})
	a := windowsOf(one, sid)[0]["focused_block_id"].(string)
	oneID := one.must("server.whoami", map[string]any{})["client_id"]
	twoID := two.must("server.whoami", map[string]any{})["client_id"]

	one.must("session.own_block", map[string]any{"session_id": sid, "block_ids": []any{a}, "mode": "take"})
	two.must("session.own_block", map[string]any{"session_id": sid, "block_ids": []any{a}, "mode": "request"})
	got := one.must("session.disown_block", map[string]any{"session_id": sid, "block_ids": []any{a, a}})
	if bl := got["blocks"].([]any); len(bl) != 1 || bl[0].(map[string]any)["owner"] != twoID {
		t.Fatalf("passed to the next in line: %v (one is %v)", got, oneID)
	}
	got = two.must("session.disown_block", map[string]any{"session_id": sid})
	if bl := got["blocks"].([]any); len(bl) != 1 || bl[0].(map[string]any)["owner"] != nil {
		t.Fatalf("no one left in line: %v", got)
	}
	if _, e := one.call("session.disown_block", map[string]any{"session_id": sid, "block_ids": []any{"block:nope"}}); e["code"] != "bad_request" {
		t.Fatalf("unknown block: %v", e)
	}
	watcher := connect(t, url, nil)
	watcher.must("session.attach_all", map[string]any{"event_scope": "session"})
	if _, e := watcher.call("session.disown_block", map[string]any{"session_id": sid}); e["code"] != "bad_request" {
		t.Fatalf("attach_all only: %v", e)
	}
}

// transfer_window moves a window, its programs running, to another session.
func TestTransferWindow(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	from := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell},
		map[string]any{"layout": catShell}}})["session_id"].(string)
	to := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": from})
	r.must("session.attach", map[string]any{"session_id": to})
	moving := windowsOf(r, from)[1]
	block := moving["focused_block_id"].(string)
	there := windowsOf(r, to)[0]["window_id"]

	tk := r.must("data.connect", map[string]any{"session_id": from, "block_id": block, "data_ref_id": "terminal"})["ticket"].(string)
	st, _ := openData(t, url, ticketHello(t, tk))
	typeText(r, from, block, "STILL_HERE\r")
	st.until(t, "STILL_HERE")

	if _, e := r.call("session.transfer_window", map[string]any{"session_id": from, "window_id": moving["window_id"],
		"to_session_id": from}); e["code"] != "bad_request" {
		t.Fatalf("to itself: %v", e)
	}
	if _, e := r.call("session.transfer_window", map[string]any{"session_id": from, "window_id": moving["window_id"],
		"to_session_id": "session:nope"}); e["code"] != "session_not_found" {
		t.Fatalf("to nowhere: %v", e)
	}
	out := r.must("session.transfer_window", map[string]any{"session_id": from, "window_id": moving["window_id"],
		"to_session_id": to, "before_window_id": there, "focus": true})
	if out["revision"] == nil || out["to_revision"] == nil {
		t.Fatalf("reply: %v", out)
	}
	if code, _ := closeCode(t, st.conn); code != statusBlockGone {
		t.Fatalf("the stream through the old session closed %d", code)
	}
	if ws := windowsOf(r, from); len(ws) != 1 {
		t.Fatalf("left behind: %v", ws)
	}
	view := r.must("session.view", map[string]any{"session_id": to})
	ws := view["windows"].([]any)
	if len(ws) != 2 || ws[0].(map[string]any)["window_id"] != moving["window_id"] || view["active_window_id"] != moving["window_id"] {
		t.Fatalf("arrived: %v", view)
	}
	tk = r.must("data.connect", map[string]any{"session_id": to, "block_id": block, "data_ref_id": "terminal"})["ticket"].(string)
	st, _ = openData(t, url, ticketHello(t, tk))
	st.until(t, "STILL_HERE")
}

// A server shutting down ends its streams going away (1001), not as if
// their blocks had gone: a restart may bring them back.
func TestStreamShutdown(t *testing.T) {
	srv, url := start(t)
	r := connect(t, url, nil)
	sid := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	b := windowsOf(r, sid)[0]["focused_block_id"].(string)
	tk := r.must("data.connect", map[string]any{"session_id": sid, "block_id": b, "data_ref_id": "terminal"})["ticket"].(string)
	st, _ := openData(t, url, ticketHello(t, tk))
	typeText(r, sid, b, "UP\r")
	st.until(t, "UP")
	srv.Close()
	if code, _ := closeCode(t, st.conn); code != websocket.StatusGoingAway {
		t.Fatalf("the stream closed %d", code)
	}
}
