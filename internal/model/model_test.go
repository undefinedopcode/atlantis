package model

import (
	"encoding/json"
	"regexp"
	"slices"
	"testing"
)

// plain makes placeholder blocks.
func plain(_ string, spec BlockSpec) (*Block, error) {
	return &Block{Flavor: spec.Flavor, Creator: "com.superlogical.terminal", Label: spec.Label}, nil
}

func shell() any {
	return map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell"}}
}

func mustSession(t *testing.T) *Session {
	t.Helper()
	s, err := NewSession("", nil, plain)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// grid makes one window of four panes:  a | b
//
//	c | d
func grid(t *testing.T) (*Session, *Window, [4]string) {
	t.Helper()
	s := mustSession(t)
	w := s.Windows[0]
	a := w.Focused
	ids, _, _, err := s.NewSplit(w.ID, a, "horizontal", "after", 0.5, shell(), true, plain)
	if err != nil {
		t.Fatal(err)
	}
	b := ids[0]
	ids, _, _, err = s.NewSplit(w.ID, a, "vertical", "after", 0.5, shell(), false, plain)
	if err != nil {
		t.Fatal(err)
	}
	c := ids[0]
	ids, _, _, err = s.NewSplit(w.ID, b, "vertical", "after", 0.5, shell(), false, plain)
	if err != nil {
		t.Fatal(err)
	}
	return s, w, [4]string{a, b, c, ids[0]}
}

func TestNewSessionAndView(t *testing.T) {
	s := mustSession(t)
	if s.Label != "Shell" || len(s.Windows) != 1 || len(s.Blocks) != 1 {
		t.Fatalf("session: %+v", s)
	}
	v := s.View("host", 21)
	b, _ := json.Marshal(v)
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back["active_window_id"] != s.Windows[0].ID {
		t.Fatalf("active window: %v", back["active_window_id"])
	}
	layer := back["windows"].([]any)[0].(map[string]any)["layers"].([]any)[0].(map[string]any)
	if layer["kind"] != "tiled" || layer["bounds"].([]any)[2] != 1.0 {
		t.Fatalf("layer: %v", layer)
	}
	if layer["layout"].(map[string]any)["focused"] != true {
		t.Fatalf("focused leaf: %v", layer["layout"])
	}
}

func TestSplitRectsAndResize(t *testing.T) {
	s, w, ids := grid(t)
	got, rects := w.Rects()
	if !slices.Equal(got, []string{ids[0], ids[2], ids[1], ids[3]}) {
		t.Fatalf("layout order %v", got)
	}
	if rects[1] != (Rect{0, 0.5, 0.5, 0.5}) || rects[3] != (Rect{0.5, 0.5, 0.5, 0.5}) {
		t.Fatalf("rects %v", rects)
	}
	// The left/right split is between a (before) and d (after).
	if ch, err := s.ResizePane(ids[0], ids[3], "horizontal", 0.3); err != nil || !ch {
		t.Fatalf("resize: %v %v", ch, err)
	}
	_, rects = w.Rects()
	if rects[2].X != 0.3 {
		t.Fatalf("after resize %v", rects)
	}
	// The nearest vertical split with a before and c after.
	if ch, err := s.ResizePane(ids[0], ids[2], "vertical", 0.25); err != nil || !ch {
		t.Fatalf("resize vertical: %v %v", ch, err)
	}
	if _, err := s.ResizePane(ids[0], ids[1], "vertical", 0.5); err == nil {
		t.Fatal("no vertical split between a and b")
	}
}

func TestFocusDirection(t *testing.T) {
	s, w, ids := grid(t)
	a, b, c, d := ids[0], ids[1], ids[2], ids[3]
	s.FocusBlock(a)
	step := func(dir, want string) {
		t.Helper()
		if _, err := s.FocusDirection("", dir); err != nil {
			t.Fatal(err)
		}
		if w.Focused != want {
			t.Fatalf("%s: focused %s, want %s", dir, w.Focused, want)
		}
	}
	step("right", b)
	step("down", d)
	step("left", c)
	step("up", a)
	step("left", a) // nothing there; no wrap
	step("up", a)
}

func TestFocusDirectionPrefersOverlap(t *testing.T) {
	// a | b, with b split into b1 over b2 (b1 the top 30%). Right from a,
	// whose centre is level with b2, goes to b2: both touch a's edge, b2
	// overlaps a more.
	s := mustSession(t)
	w := s.Windows[0]
	a := w.Focused
	ids, _, _, _ := s.NewSplit(w.ID, a, "horizontal", "after", 0.5, shell(), false, plain)
	b1 := ids[0]
	ids, _, _, _ = s.NewSplit(w.ID, b1, "vertical", "after", 0.3, shell(), false, plain)
	b2 := ids[0]
	s.FocusBlock(a)
	s.FocusDirection("", "right")
	if w.Focused != b2 {
		t.Fatalf("right from a: %s, want b2 %s", w.Focused, b2)
	}
}

func TestFocusPaneAndWindowSteps(t *testing.T) {
	s, w, ids := grid(t)
	s.FocusBlock(ids[0])
	order := []string{ids[0], ids[2], ids[1], ids[3]}
	for i := 1; i < 4; i++ {
		s.FocusPane("", +1, false)
		if w.Focused != order[i] {
			t.Fatalf("next %d: %s", i, w.Focused)
		}
	}
	if ch, _ := s.FocusPane("", +1, false); ch {
		t.Fatal("no wrap: stays at the last")
	}
	s.FocusPane("", +1, true)
	if w.Focused != order[0] {
		t.Fatal("wrapped to the first")
	}
	s.FocusPane("", -1, true)
	if w.Focused != order[3] {
		t.Fatal("previous wraps to the last")
	}

	w2, _, _ := s.NewWindow(shell(), "two", false, plain)
	if s.ActiveWindow() == w2 {
		t.Fatal("not focused: the first stays active")
	}
	s.FocusWindowStep(+1, false)
	if s.ActiveWindow() != w2 {
		t.Fatal("next window")
	}
	if ch, _ := s.FocusWindowStep(+1, false); ch {
		t.Fatal("no wrap past the last window")
	}
	s.FocusWindowStep(+1, true)
	if s.ActiveWindow() != w {
		t.Fatal("wrapped to the first window")
	}
}

func TestZoom(t *testing.T) {
	s, w, ids := grid(t)
	s.FocusBlock(ids[0])
	id, z, ch, err := s.ZoomBlock("", ids[3], nil)
	if err != nil || !z || !ch || id != ids[3] || w.Zoomed != ids[3] || w.Focused != ids[3] {
		t.Fatalf("zoom: %v %v %v %v", id, z, ch, err)
	}
	if got, rects := w.Rects(); len(got) != 1 || rects[0] != Full {
		t.Fatal("zoomed: one block, whole window")
	}
	s.FocusPane("", +1, true) // one visible block: nowhere to go
	if w.Zoomed != ids[3] {
		t.Fatal("still zoomed")
	}
	s.FocusBlock(ids[1])
	if w.Zoomed != "" {
		t.Fatal("focusing another block ends a zoom")
	}
	s.ZoomBlock("", "", nil)
	if w.Zoomed != ids[1] {
		t.Fatal("zoom with no block: the focused one")
	}
	s.ZoomBlock("", "", nil)
	if w.Zoomed != "" {
		t.Fatal("toggled off")
	}
}

func TestFloatingLayers(t *testing.T) {
	s, w, ids := grid(t)
	l, err := s.FloatBlock(ids[3], Rect{0.2, 0.2, 0.5, 0.5})
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Layers) != 2 || w.Tiled().Root.find(ids[3]) != nil || l.Root.BlockID != ids[3] {
		t.Fatal("floated out of the tiled layer")
	}
	l2, newIDs, err := s.NewLayer(w.ID, Rect{0.5, 0.5, 0.4, 0.4}, shell(), true, plain)
	if err != nil || w.Focused != newIDs[0] {
		t.Fatal("new layer, focused")
	}
	if ch, _ := s.MoveLayer(l.ID, "", true); !ch || w.Layers[2] != l {
		t.Fatal("raised to the top")
	}
	if ch, _ := s.MoveLayer(l.ID, l2.ID, false); !ch || w.Layers[1] != l {
		t.Fatal("lowered below l2")
	}
	if _, err := s.MoveLayer(w.Tiled().ID, "", true); err == nil {
		t.Fatal("the tiled layer can't move")
	}
	if ch, _ := s.ResizeLayer(l.ID, Rect{0, 0, 1, 1}); !ch {
		t.Fatal("resized")
	}
	s.SetLayerState(l2.ID, "minimized", false)
	got, _ := w.Rects()
	if slices.Contains(got, newIDs[0]) {
		t.Fatal("minimized: not shown")
	}
	gone, err := s.CloseLayer(l2.ID)
	if err != nil || !slices.Equal(gone, newIDs) || s.Blocks[newIDs[0]] != nil {
		t.Fatal("closed with its blocks")
	}
	// Docked back next to a.
	if _, err := s.MoveBlock(ids[3], ids[0], "horizontal", "after", 0); err != nil {
		t.Fatal(err)
	}
	if len(w.Layers) != 1 {
		t.Fatal("the emptied floating layer goes")
	}
}

func TestMoveSwapAndRemove(t *testing.T) {
	s, w, ids := grid(t)
	w2, _, _ := s.NewWindow(shell(), "two", false, plain)
	other := w2.Focused
	if _, err := s.MoveBlock(other, ids[0], "", "", 0); err != nil {
		t.Fatal(err)
	}
	if s.Window(w2.ID) != nil {
		t.Fatal("a window emptied by a move goes")
	}
	if len(w.Blocks()) != 5 {
		t.Fatal("five panes now")
	}
	s.FocusBlock(ids[1])
	s.SwapBlocks(ids[1], ids[2])
	if w.Focused != ids[2] {
		t.Fatal("focus follows the swap")
	}
	for _, id := range w.Blocks() {
		s.RemoveBlock(id)
	}
	if len(s.Windows) != 0 || len(s.Blocks) != 0 {
		t.Fatal("all removed: no windows left")
	}
}

func TestBadInput(t *testing.T) {
	s := mustSession(t)
	if _, _, err := s.BuildLayout(map[string]any{"split": map[string]any{"direction": "diagonal"}}, plain); err == nil {
		t.Fatal("bad direction")
	}
	if _, _, err := s.BuildLayout("x", plain); err == nil {
		t.Fatal("not an object")
	}
	for _, b := range []any{nil, map[string]any{"x": 0.0, "y": 0.0, "w": 1.5, "h": 1.0},
		map[string]any{"x": 0.0, "y": 0.0, "w": 0.0, "h": 1.0}} {
		if _, err := ParseBounds(b); err == nil {
			t.Fatalf("bounds %v accepted", b)
		}
	}
	if _, err := ParseBounds(map[string]any{"x": 0.2, "y": 0.1, "w": 0.8, "h": 0.9}); err != nil {
		t.Fatal(err)
	}
}

// Rects go as [x, y, w, h], as Rex's do; state saved with {x, y, w, h}
// still reads.
func TestRectJSON(t *testing.T) {
	out, _ := json.Marshal(Rect{0.1, 0.2, 0.3, 0.4})
	if string(out) != "[0.1,0.2,0.3,0.4]" {
		t.Fatalf("marshal: %s", out)
	}
	for _, in := range []string{`[0.1,0.2,0.3,0.4]`, `{"x":0.1,"y":0.2,"w":0.3,"h":0.4}`} {
		var r Rect
		if err := json.Unmarshal([]byte(in), &r); err != nil || r != (Rect{0.1, 0.2, 0.3, 0.4}) {
			t.Fatalf("unmarshal %s: %v %v", in, r, err)
		}
	}
	var r Rect
	if json.Unmarshal([]byte(`[1,2]`), &r) == nil {
		t.Fatal("a short array read")
	}
}

// A window given no label is named as Rex names one: "Window " and the last
// 8 hex digits of its id. One given a label keeps it.
func TestDefaultWindowLabel(t *testing.T) {
	s := mustSession(t)
	w, _, err := s.NewWindow(shell(), "", false, plain)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Window " + w.ID[len(w.ID)-8:]; w.Label != want || !regexp.MustCompile(`^Window [0-9a-f]{8}$`).MatchString(w.Label) {
		t.Fatalf("label %q, want %q", w.Label, want)
	}
	if w, _, _ := s.NewWindow(shell(), "build", false, plain); w.Label != "build" {
		t.Fatalf("given label became %q", w.Label)
	}
}
