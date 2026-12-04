package server

import (
	"testing"
)

// stepChanged: the next step_changed (a session's terminals send block
// events of their own).
func stepChanged(r *rex) map[string]any {
	for {
		if ev := r.event("block_event"); ev["name"] == "step_changed" {
			return ev
		}
	}
}

// The onboarding block as Rex 1.0.2 has it: a step and its generation,
// step_changed on a change only, and Rex's errors.
func TestOnboardingBlock(t *testing.T) {
	state := t.TempDir()
	srv, _, r, sid := tunnelSession(t, Options{StateDir: state, Persist: true})
	call := func(block, method string, args any) (map[string]any, map[string]any) {
		return r.call(onboardingCreator+"."+method, map[string]any{"session_id": sid, "block_id": block, "args": args})
	}
	p := r.must("session.new_block", map[string]any{"session_id": sid, "flavor": onboardingFlavor,
		"options": map[string]any{"step": "look", "other": 1}})
	b := p["block_id"].(string)
	if st, _ := call(b, "state", map[string]any{}); st["generation"] != 0.0 || st["step"] != "look" {
		t.Fatalf("state %v", st)
	}
	if st, _ := call(b, "set_step", map[string]any{"step": "look"}); st["generation"] != 0.0 {
		t.Errorf("same step: %v", st)
	}
	if st, _ := call(b, "set_step", map[string]any{"step": "migrate"}); st["generation"] != 1.0 || st["step"] != "migrate" {
		t.Errorf("moved: %v", st)
	}
	if ev := stepChanged(r); ev["block_id"] != b || ev["creator_name"] != onboardingCreator ||
		ev["payload"].(map[string]any)["generation"] != 1.0 || ev["payload"].(map[string]any)["step"] != "migrate" {
		t.Errorf("event %v", ev)
	}
	if st, _ := call(b, "set_step", map[string]any{"step": ""}); st["generation"] != 2.0 || st["step"] != nil {
		t.Errorf("first step: %v", st)
	}
	if ev := stepChanged(r); ev["payload"].(map[string]any)["step"] != nil {
		t.Errorf("event %v", ev)
	}
	// By block.method too; unknown arguments are ignored.
	if st := r.must("block.method", map[string]any{"session_id": sid, "block_id": b, "method": "set_step",
		"args": map[string]any{"step": "z", "x": 1}}); st["generation"] != 3.0 {
		t.Errorf("block.method: %v", st)
	}

	for _, c := range []struct {
		method, code, msg string
		args              any
	}{
		{"set_step", "bad_request", `validating input: validating root: required: missing properties: ["step"]`, map[string]any{}},
		{"set_step", "bad_request", "decoding input: json: cannot unmarshal number into Go struct field SetStepReq.step of type string", map[string]any{"step": 5}},
		{"nope", "method_not_found", `method not found: "nope"`, map[string]any{}},
	} {
		if _, e := call(b, c.method, c.args); e["code"] != c.code || e["message"] != c.msg {
			t.Errorf("%s %v: %v", c.method, c.args, e)
		}
	}
	_, e := r.call("session.new_block", map[string]any{"session_id": sid, "flavor": onboardingFlavor, "options": map[string]any{"step": 3}})
	if e["message"] != `creating "com.superlogical.onboarding.onboarding": decoding flavor options: json: cannot unmarshal number into Go struct field Options.step of type string` {
		t.Errorf("options: %v", e)
	}
	// A terminal's method on it.
	if _, e := r.call(terminalCreator+".title", map[string]any{"session_id": sid, "block_id": b, "args": map[string]any{}}); e["code"] != "conflict" ||
		e["message"] != "com.superlogical.terminal.title is for com.superlogical.terminal blocks, but block "+b+" is a com.superlogical.onboarding block" {
		t.Errorf("terminal method: %v", e)
	}
	// Input is taken and dropped; there's no stream.
	if p := r.must("block.event", map[string]any{"session_id": sid, "block_id": b, "event": map[string]any{"type": "paste", "text": "x"}}); len(p) != 0 {
		t.Errorf("event: %v", p)
	}
	if p := r.must("client.key", map[string]any{"session_id": sid, "block_id": b, "key": map[string]any{"key": "key_a"}}); p["handled"] != false {
		t.Errorf("key: %v", p)
	}
	if _, e := r.call("data.connect", map[string]any{"session_id": sid, "block_id": b, "data_ref_id": "x:1"}); e["code"] != "not_found" ||
		e["message"] != "block data provider not found: "+b {
		t.Errorf("data.connect: %v", e)
	}
	d := r.must("session.describe_block", map[string]any{"session_id": sid, "block_id": b})
	if d["block"].(map[string]any)["label"] != "onboarding" || d["api"].(map[string]any)["methods"].(map[string]any)["set_step"] == nil {
		t.Errorf("described %v", d)
	}
	// Errors carry their HTTP status, as Rex's do.
	if _, e := call(b, "nope", map[string]any{}); e["status"] != 404.0 {
		t.Errorf("status: %v", e)
	}
	if _, e := call(b, "set_step", map[string]any{}); e["status"] != 400.0 {
		t.Errorf("status: %v", e)
	}

	// Where it was, after a restart.
	srv.Close()
	srv2, url2 := startWith(t, Options{StateDir: state, Persist: true})
	srv2.SetHostID(srv.hostID)
	if n, err := srv2.RestoreSessions(); err != nil || n != 1 {
		t.Fatalf("restored %d: %v", n, err)
	}
	r2 := connect(t, url2, nil)
	r2.must("session.attach", map[string]any{"session_id": sid})
	if st := r2.must(onboardingCreator+".state", map[string]any{"session_id": sid, "block_id": b, "args": map[string]any{}}); st["generation"] != 3.0 || st["step"] != "z" {
		t.Errorf("restored: %v", st)
	}
}

// block_creator.list and the catalogue list it, as Rex does.
func TestOnboardingListed(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	var names []string
	for _, c := range r.must("block_creator.list", map[string]any{})["creators"].([]any) {
		names = append(names, c.(map[string]any)["name"].(string))
	}
	want := []string{fsCreator, onboardingCreator, terminalCreator, tunnelCreator}
	if len(names) != len(want) {
		t.Fatalf("creators %v", names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("creators %v", names)
		}
	}
	found := false
	for _, bt := range r.must("help.all", map[string]any{})["block_types"].([]any) {
		found = found || bt.(map[string]any)["creator"] == onboardingCreator
	}
	if !found {
		t.Error("not in help.all")
	}
}
