package model

// Zooms (Rex API revision 21). A window has two: the tiled layer's, which
// lasts while focus visits floating layers, and a floating block's, which
// covers everything and so lasts only while that block has focus. Each
// follows its block; layout changes don't end them by themselves.

// fixZooms ends the zooms that no longer hold: a tiled zoom whose block has
// left the tiled layer, or when another tiled block has focus; a floating
// zoom whose block has lost focus or left the floating layers.
func (w *Window) fixZooms() bool {
	changed := false
	if id := w.FloatZoomed; id != "" {
		if l := w.layerOf(id); l == nil || l.Kind != "floating" || w.Focused != id {
			w.FloatZoomed, changed = "", true
		}
	}
	if id := w.Zoomed; id != "" {
		l := w.layerOf(id)
		fl := w.layerOf(w.Focused)
		if l == nil || l.Kind != "tiled" || (fl != nil && fl.Kind == "tiled" && w.Focused != id) {
			w.Zoomed, changed = "", true
		}
	}
	return changed
}

// FixZooms applies fixZooms to every window, after a change.
func (s *Session) FixZooms() {
	for _, w := range s.Windows {
		w.fixZooms()
	}
}

// ZoomedBlock is the focused block when it is zoomed (zoomed_block_id).
func (w *Window) ZoomedBlock() string {
	if w.Focused != "" && (w.Focused == w.Zoomed || w.Focused == w.FloatZoomed) {
		return w.Focused
	}
	return ""
}

// layerOf finds the layer a block is in.
func (w *Window) layerOf(blockID string) *Layer {
	if blockID == "" {
		return nil
	}
	for _, l := range w.Layers {
		if l.Root.find(blockID) != nil {
			return l
		}
	}
	return nil
}
