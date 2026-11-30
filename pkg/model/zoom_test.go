package model

import "testing"

// Revision 21: a tiled zoom outlives focus visiting a floating layer, and
// a floating zoom lasts only while its block has focus.
func TestTwoZooms(t *testing.T) {
	s, w, ids := grid(t)
	a, b := ids[0], ids[1]
	s.ZoomBlock("", a, nil)
	l, fl, err := s.NewLayer(w.ID, Rect{X: .2, Y: .2, W: .5, H: .5}, shell(), true, plain)
	if err != nil {
		t.Fatal(err)
	}
	f := fl[0]
	if w.Focused != f || w.Zoomed != a || w.ZoomedBlock() != "" {
		t.Fatalf("a popup with focus over the zoom: focused %s, tiled zoom %q", w.Focused, w.Zoomed)
	}
	if got, rects := w.Rects(); len(got) != 2 || got[0] != a || rects[0] != Full || got[1] != f {
		t.Fatalf("the tiled zoom under the popup: %v %v", got, rects)
	}
	// Old clients see no zoom while the popup has focus; new ones see both.
	if wo := s.View("h", 20)["windows"].([]any)[0].(map[string]any); wo["zoomed_block_id"] != nil || wo["tiled_zoomed_block_id"] != nil {
		t.Fatalf("revision 20 view: %v", wo)
	}
	if wo := s.View("h", 21)["windows"].([]any)[0].(map[string]any); wo["tiled_zoomed_block_id"] != a || wo["zoomed_block_id"] != nil {
		t.Fatalf("revision 21 view: %v", wo)
	}

	// A floating zoom on top, ended by focus leaving it.
	s.ZoomBlock("", f, nil)
	if w.FloatZoomed != f || w.Zoomed != a || w.ZoomedBlock() != f {
		t.Fatalf("both zooms: float %q tiled %q", w.FloatZoomed, w.Zoomed)
	}
	if got, _ := w.Rects(); len(got) != 1 || got[0] != f {
		t.Fatalf("a floating zoom shows alone: %v", got)
	}
	s.FocusBlock(a)
	if w.FloatZoomed != "" || w.Zoomed != a || w.ZoomedBlock() != a {
		t.Fatalf("back on the tiled zoom: float %q tiled %q", w.FloatZoomed, w.Zoomed)
	}

	// The popup closing leaves the tiled zoom alone.
	s.FocusBlock(f)
	if _, err := s.CloseLayer(l.ID); err != nil {
		t.Fatal(err)
	}
	s.FixZooms()
	if w.Zoomed != a || w.Focused != a {
		t.Fatalf("after the popup: focused %s, zoom %q", w.Focused, w.Zoomed)
	}

	// A split without focus keeps it; one with focus, or focusing another
	// tiled block, ends it.
	s.NewSplit(w.ID, a, "horizontal", "after", 0.5, shell(), false, plain)
	s.FixZooms()
	if w.Zoomed != a {
		t.Fatal("a split without focus ended the zoom")
	}
	s.FocusBlock(b)
	if w.Zoomed != "" {
		t.Fatal("another tiled block focused: the zoom ends")
	}

	// Moving the zoomed block within the tiled layer keeps it; floating it
	// ends it.
	s.ZoomBlock("", b, nil)
	if _, err := s.MoveBlock(b, ids[2], "vertical", "after", 0.5); err != nil {
		t.Fatal(err)
	}
	s.FixZooms()
	if w.Zoomed != b {
		t.Fatal("a move within the tiled layer ended the zoom")
	}
	if _, err := s.FloatBlock(b, Rect{X: .1, Y: .1, W: .3, H: .3}); err != nil {
		t.Fatal(err)
	}
	s.FixZooms()
	if w.Zoomed != "" {
		t.Fatal("floating the zoomed block ends the tiled zoom")
	}
}
