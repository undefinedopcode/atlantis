package server

import (
	"strings"
	"testing"
)

// Requests are checked as Rex checks them: these are the official server's
// answers (probed 2026-11-27), refusals and all.
func TestValidation(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	sid := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})["session_id"].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	w := windowsOf(r, sid)[0]
	a := w["focused_block_id"].(string)
	split := func(extra map[string]any) map[string]any {
		args := map[string]any{"session_id": sid, "anchor_id": a, "direction": "horizontal", "side": "after", "layout": catShell}
		for k, v := range extra {
			if v == nil {
				delete(args, k)
			} else {
				args[k] = v
			}
		}
		return args
	}
	refused := func(what, method string, args map[string]any, want string) {
		t.Helper()
		_, e := r.call(method, args)
		if e == nil || e["code"] != "bad_request" || !strings.Contains(e["message"].(string), want) {
			t.Fatalf("%s: %v, want bad_request with %q", what, e, want)
		}
	}

	// Unknown fields are let be; a null is as good as leaving a field out.
	r.must("session.new_split", split(map[string]any{"bogus": 1}))
	r.must("session.new_split", split(map[string]any{"ratio": nil}))
	r.must("server.status", map[string]any{"bogus": 1})

	refused("no direction", "session.new_split", split(map[string]any{"direction": nil}),
		`validating input: validating root: required: missing properties: ["direction"]`)
	refused("no direction or side", "session.new_split", split(map[string]any{"direction": nil, "side": nil}),
		`missing properties: ["direction" "side"]`)
	refused("anchor and window", "session.new_split", split(map[string]any{"window_id": w["window_id"]}),
		"anchor_id and window_id are mutually exclusive")
	refused("a number for a string", "session.set_label", map[string]any{"session_id": sid, "label": 5}, "label")
	refused("a fraction for an integer", "focus_history.reverse", map[string]any{"cursor": 1.5}, "cursor")
	refused("bounds of three", "session.float_block", map[string]any{"session_id": sid, "block_id": a,
		"bounds": []any{0.1, 0.1, 0.5}}, "bounds")
	// A block method's arguments, which Rex calls the root.
	refused("resize without its size", terminalCreator+".resize", map[string]any{"session_id": sid, "block_id": a,
		"args": map[string]any{}}, `validating root: required: missing properties: ["columns" "rows"]`)
	refused("rows a string", terminalCreator+".resize", map[string]any{"session_id": sid, "block_id": a,
		"args": map[string]any{"rows": "x", "columns": 80}}, "rows")

	// A method newer than the connection's revision, before its arguments.
	old := connect(t, url, map[string]any{"api_revision": 21, "api_min_revision": 8})
	if _, e := old.call("session.transfer_window", map[string]any{}); e == nil || e["code"] != "revision_too_low" ||
		!strings.Contains(e["message"].(string), "needs API revision 22, but this connection uses revision 21") {
		t.Fatalf("transfer_window at 21: %v", e)
	}

	// Both bounds spellings Rex takes.
	r.must("session.float_block", map[string]any{"session_id": sid, "block_id": a, "bounds": []any{0.1, 0.1, 0.5, 0.5}})
}
