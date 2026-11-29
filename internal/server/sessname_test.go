package server

import (
	"regexp"
	"testing"
)

// A session created without a label is named as Rex names one, but with an
// animal: "brisk-otter", one no live session has. A label given is kept.
func TestSessionNames(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "session", "attach_session_ids": []any{}})
	name := regexp.MustCompile(`^[a-z]{3,6}-[a-z]{3,6}$`)
	seen := map[string]bool{}
	for range 20 {
		res := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": catShell}}})
		label := res["session"].(map[string]any)["label"].(string)
		if !name.MatchString(label) {
			t.Fatalf("label %q", label)
		}
		if seen[label] {
			t.Fatalf("label %q given twice", label)
		}
		seen[label] = true
	}
	res := r.must("session.create", map[string]any{"label": "  work ", "initial_windows": []any{map[string]any{"layout": catShell}}})
	if got := res["session"].(map[string]any)["label"]; got != "work" {
		t.Fatalf("given label became %q", got)
	}
}
