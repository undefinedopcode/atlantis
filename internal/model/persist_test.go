package model

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestSaveAndRestore(t *testing.T) {
	s, w, ids := grid(t)
	s.Label = "work"
	w.Label = "main"
	if _, err := s.FloatBlock(ids[3], Rect{0.1, 0.1, 0.5, 0.5}); err != nil {
		t.Fatal(err)
	}
	w2, _, err := s.NewWindow(shell(), "second", false, plain)
	if err != nil {
		t.Fatal(err)
	}
	s.Active = w2.ID
	s.SetBlockLabel(ids[1], "logs")
	yes := true
	s.ZoomBlock(w.ID, ids[2], &yes)

	saved := s.Save(func(b *Block) map[string]any { return map[string]any{"cwd": "/" + b.ID} })
	data, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	var back Saved
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Blocks) != 5 || back.Blocks[0].Extra["cwd"] != "/"+back.Blocks[0].ID {
		t.Fatalf("blocks %+v", back.Blocks)
	}
	r, err := back.Restore()
	if err != nil {
		t.Fatal(err)
	}
	// The same structure, ids and all: compare the clients' views.
	strip := func(s *Session) any {
		v, _ := json.Marshal(s.View("h", 21))
		var out map[string]any
		json.Unmarshal(v, &out)
		delete(out, "revision")
		return out
	}
	if !reflect.DeepEqual(strip(s), strip(r)) {
		a, _ := json.Marshal(strip(s))
		b, _ := json.Marshal(strip(r))
		t.Fatalf("restored differs:\n%s\n%s", a, b)
	}
	for id, b := range r.Blocks {
		if b.Impl != nil || s.Blocks[id] == nil || b.Label != s.Blocks[id].Label {
			t.Fatalf("block %s: %+v", id, b)
		}
	}
}

func TestRestoreDropsWhatDoesntHoldTogether(t *testing.T) {
	s, w, ids := grid(t)
	saved := s.Save(nil)
	// Lose one block's record, and place another twice.
	saved.Blocks = saved.Blocks[1:]
	saved.Windows[0].Layers[0].Root.Split.After.Split.After = &Node{BlockID: ids[2]}
	saved.Windows[0].Focused = "block:gone"
	r, err := saved.Restore()
	if err != nil {
		t.Fatal(err)
	}
	got := r.Windows[0].Blocks()
	if len(got) != 2 || len(r.Blocks) != 2 || r.Windows[0].Focused != got[0] || r.Windows[0].ID != w.ID {
		t.Fatalf("blocks %v / %v, focus %s", got, r.Blocks, r.Windows[0].Focused)
	}
	// Nothing left in it: back windowless, as a session lasts until destroyed.
	saved.Blocks = nil
	if e, err := saved.Restore(); err != nil || len(e.Windows) != 0 || e.Active != "" {
		t.Fatalf("an empty session: %v %v", e, err)
	}
}
