package model

import "slices"

// Operations on a session. Each returns whether the session changed (the
// server then bumps its revision and announces the change) along with any
// result. Blocks an operation takes out of the session are returned so the
// server can close them.

// NewSession makes a session with a window per layout spec (one shell window
// if none).
func NewSession(label string, layouts []any, make Factory) (*Session, error) {
	s := &Session{ID: NewID("session"), Label: label, Blocks: map[string]*Block{}}
	if s.Label == "" {
		s.Label = "Shell"
	}
	if len(layouts) == 0 {
		layouts = []any{map[string]any{"block": map[string]any{"flavor": "com.superlogical.terminal.shell"}}}
	}
	for _, l := range layouts {
		if _, _, err := s.NewWindow(l, "", true, make); err != nil {
			return s, err
		}
	}
	return s, nil
}

// NewWindow adds a window holding a layout; focus makes it active.
func (s *Session) NewWindow(spec any, label string, focus bool, make Factory) (*Window, []string, error) {
	root, ids, err := s.BuildLayout(spec, make)
	if err != nil {
		return nil, ids, err
	}
	id := NewID("window")
	if label == "" {
		label = DefaultWindowLabel(id)
	}
	w := &Window{ID: id, Label: label, Focused: ids[0],
		Layers: []*Layer{{ID: NewID("layer"), Kind: "tiled", Bounds: Full, Root: root}}}
	s.Windows = append(s.Windows, w)
	if focus || s.Active == "" {
		s.Active = w.ID
	}
	return w, ids, nil
}

// CloseWindow removes a window and returns its blocks.
func (s *Session) CloseWindow(id string) ([]string, error) {
	w := s.Window(id)
	if w == nil {
		return nil, notFound("window not found")
	}
	ids := w.Blocks()
	s.dropWindow(w)
	for _, b := range ids {
		delete(s.Blocks, b)
	}
	return ids, nil
}

func (s *Session) dropWindow(w *Window) {
	i := slices.Index(s.Windows, w)
	if i < 0 {
		return
	}
	s.Windows = slices.Delete(s.Windows, i, i+1)
	if s.Active == w.ID {
		s.Active = ""
		if len(s.Windows) > 0 {
			s.Active = s.Windows[min(i, len(s.Windows)-1)].ID
		}
	}
}

// FocusWindow makes a window active.
func (s *Session) FocusWindow(id string) (bool, error) {
	w := s.Window(id)
	if w == nil {
		return false, notFound("window not found")
	}
	if s.Active == w.ID {
		return false, nil
	}
	s.Active = w.ID
	return true, nil
}

// SetWindowLabel renames a window.
func (s *Session) SetWindowLabel(id, label string) (bool, error) {
	w := s.Window(id)
	if w == nil {
		return false, notFound("window not found")
	}
	if w.Label == label {
		return false, nil
	}
	w.Label = label
	return true, nil
}

// MoveWindow puts a window before another, or last.
func (s *Session) MoveWindow(id, beforeID string) (bool, error) {
	w := s.Window(id)
	if w == nil {
		return false, notFound("window not found")
	}
	if beforeID == id {
		return false, nil
	}
	var before *Window
	if beforeID != "" {
		if before = s.Window(beforeID); before == nil {
			return false, notFound("window %s not found", beforeID)
		}
	}
	old := slices.Clone(s.Windows)
	i := slices.Index(s.Windows, w)
	s.Windows = slices.Delete(s.Windows, i, i+1)
	to := len(s.Windows)
	if before != nil {
		to = slices.Index(s.Windows, before)
	}
	s.Windows = slices.Insert(s.Windows, to, w)
	return !slices.Equal(old, s.Windows), nil
}

// NewSplit splits the anchor block's leaf (the window's focused block if no
// anchor) and puts a new layout on one side.
// NewSplit splits the anchor block's pane (the window's focused one if no
// anchor): the new blocks' ids, and the anchor and split it made.
func (s *Session) NewSplit(windowID, anchor, direction, side string, ratio float64, spec any, focus bool,
	make Factory) (ids []string, anchorID, splitID string, err error) {
	if direction == "" {
		direction = "horizontal"
	}
	if direction != "horizontal" && direction != "vertical" {
		return nil, "", "", badRequest("invalid split direction %q", direction)
	}
	if side == "" {
		side = "after"
	}
	if side != "before" && side != "after" {
		return nil, "", "", badRequest("invalid split side %q", side)
	}
	if ratio == 0 {
		ratio = 0.5
	}
	if !validRatio(ratio) {
		return nil, "", "", badRequest("ratio must be between zero and one")
	}
	w := s.Window(windowID)
	if anchor == "" {
		if w == nil {
			w = s.ActiveWindow()
		}
		if w == nil {
			return nil, "", "", notFound("window not found")
		}
		anchor = w.Focused
	}
	pw, _, leaf := s.Placement(anchor)
	if leaf == nil {
		return nil, "", "", notFound("anchor block %s not found in a window", anchor)
	}
	if w != nil && pw != w {
		return nil, "", "", badRequest("anchor block is not in the requested window")
	}
	w = pw
	root, ids, err := s.BuildLayout(spec, make)
	if err != nil {
		return ids, "", "", err
	}
	old := &Node{BlockID: leaf.BlockID}
	sp := &Split{ID: NewID("split"), Direction: direction, Ratio: ratio, Before: old, After: root}
	if side == "before" {
		sp.Before, sp.After = root, old
	}
	leaf.BlockID, leaf.Split = "", sp
	if focus {
		s.focus(w, ids[0])
	}
	return ids, anchor, sp.ID, nil
}

// NewLayer adds a floating layer to a window.
func (s *Session) NewLayer(windowID string, bounds Rect, spec any, focus bool, make Factory) (*Layer, []string, error) {
	w := s.Window(windowID)
	if w == nil {
		if windowID != "" {
			return nil, nil, notFound("window not found")
		}
		if w = s.ActiveWindow(); w == nil {
			return nil, nil, notFound("window not found")
		}
	}
	root, ids, err := s.BuildLayout(spec, make)
	if err != nil {
		return nil, ids, err
	}
	l := &Layer{ID: NewID("layer"), Kind: "floating", Bounds: bounds, Root: root}
	w.Layers = append(w.Layers, l)
	if focus {
		s.focus(w, ids[0])
	}
	return l, ids, nil
}

// FloatBlock takes a block out of its layer into a new floating layer.
func (s *Session) FloatBlock(blockID string, bounds Rect) (*Layer, error) {
	w, l, _ := s.Placement(blockID)
	if w == nil {
		return nil, notFound("block %s not found in any window", blockID)
	}
	if l.Kind == "floating" && l.Root.Split == nil {
		return nil, &Error{"conflict", "block is already floating on its own"}
	}
	focused := w.Focused == blockID
	s.unplace(w, l, blockID)
	nl := &Layer{ID: NewID("layer"), Kind: "floating", Bounds: bounds, Root: &Node{BlockID: blockID}}
	w.Layers = append(w.Layers, nl)
	if focused {
		w.Focused = blockID
	}
	return nl, nil
}

// unplace takes a block's leaf out of a layer, dropping the layer if it is a
// floating one left empty, and moving the window's focus off it.
func (s *Session) unplace(w *Window, l *Layer, blockID string) {
	l.Root, _ = l.Root.remove(blockID)
	if l.Root == nil && l.Kind == "floating" {
		if i := slices.Index(w.Layers, l); i >= 0 {
			w.Layers = slices.Delete(w.Layers, i, i+1)
		}
	}
	if w.Focused == blockID {
		w.Focused = ""
		if rest := w.Blocks(); len(rest) > 0 {
			w.Focused = rest[0]
		}
	}
}

// RemoveBlock takes a block out of the session (it closed). A window left
// with no blocks goes. Returns whether its window went.
func (s *Session) RemoveBlock(blockID string) (windowGone bool) {
	delete(s.Blocks, blockID)
	w, l, _ := s.Placement(blockID)
	if w == nil {
		return false
	}
	s.unplace(w, l, blockID)
	if len(w.Blocks()) == 0 {
		s.dropWindow(w)
		return true
	}
	return false
}

// DetachBlock takes a block out of its window, keeping it in the session.
func (s *Session) DetachBlock(blockID string) (bool, error) {
	if s.Blocks[blockID] == nil {
		return false, notFound("block not found")
	}
	w, l, _ := s.Placement(blockID)
	if w == nil {
		return false, nil
	}
	s.unplace(w, l, blockID)
	if len(w.Blocks()) == 0 {
		s.dropWindow(w)
	}
	return true, nil
}

// CloseLayer removes a floating layer and returns its blocks.
func (s *Session) CloseLayer(layerID string) ([]string, error) {
	w, l, i := s.Layer(layerID)
	if l == nil {
		return nil, notFound("layer not found")
	}
	if l.Kind != "floating" {
		return nil, badRequest("cannot close the tiled layer")
	}
	ids := l.Root.blocks()
	w.Layers = slices.Delete(w.Layers, i, i+1)
	for _, b := range ids {
		delete(s.Blocks, b)
		if w.Focused == b {
			w.Focused = ""
		}
	}
	if w.Focused == "" {
		if rest := w.Blocks(); len(rest) > 0 {
			w.Focused = rest[0]
		}
	}
	if len(w.Blocks()) == 0 {
		s.dropWindow(w)
	}
	return ids, nil
}

// ResizeLayer moves or resizes a floating layer.
func (s *Session) ResizeLayer(layerID string, bounds Rect) (bool, error) {
	_, l, _ := s.Layer(layerID)
	if l == nil {
		return false, notFound("layer not found")
	}
	if l.Kind != "floating" {
		return false, badRequest("cannot resize the tiled layer")
	}
	if l.Bounds == bounds {
		return false, nil
	}
	l.Bounds = bounds
	return true, nil
}

// SetLayerState minimizes a floating layer or brings it back.
func (s *Session) SetLayerState(layerID, state string, focus bool) (bool, error) {
	w, l, _ := s.Layer(layerID)
	if l == nil {
		return false, notFound("layer not found")
	}
	if l.Kind != "floating" {
		return false, badRequest("cannot change the tiled layer's state")
	}
	if state != "normal" && state != "minimized" {
		return false, badRequest("state must be normal or minimized")
	}
	if state == "normal" {
		state = ""
	}
	changed := l.State != state
	l.State = state
	if focus && state == "" {
		if ids := l.Root.blocks(); len(ids) > 0 && w.Focused != ids[0] {
			s.focus(w, ids[0])
			changed = true
		}
	}
	return changed, nil
}

// RaiseLayer / LowerLayer move a floating layer to the top or bottom of the
// floating ones, or just above or below another.
func (s *Session) MoveLayer(layerID, relativeID string, raise bool) (bool, error) {
	w, l, i := s.Layer(layerID)
	if l == nil {
		return false, notFound("layer not found")
	}
	if l.Kind != "floating" {
		return false, badRequest("cannot reorder the tiled layer")
	}
	layers := slices.Delete(slices.Clone(w.Layers), i, i+1)
	firstFloating := 0
	for firstFloating < len(layers) && layers[firstFloating].Kind == "tiled" {
		firstFloating++
	}
	to := firstFloating
	if raise {
		to = len(layers)
	}
	if relativeID != "" {
		rw, rl, _ := s.Layer(relativeID)
		if rl == nil || rw != w {
			return false, notFound("relative layer not found in this window")
		}
		if rl == l {
			return false, nil
		}
		to = slices.Index(layers, rl)
		if raise {
			to++
		}
		to = max(firstFloating, to)
	}
	if to == i {
		return false, nil
	}
	w.Layers = slices.Insert(layers, to, l)
	return true, nil
}

// ResizePane sets the ratio of the nearest split with one block before it and
// the other after, in a direction.
func (s *Session) ResizePane(beforeID, afterID, direction string, ratio float64) (bool, error) {
	if direction != "horizontal" && direction != "vertical" {
		return false, badRequest("invalid split direction %q", direction)
	}
	if !validRatio(ratio) {
		return false, badRequest("ratio must be between zero and one")
	}
	w, l, _ := s.Placement(beforeID)
	if w == nil {
		return false, notFound("block %s not found", beforeID)
	}
	var best *Split
	var walk func(n *Node)
	walk = func(n *Node) {
		if n == nil || n.Split == nil {
			return
		}
		if n.Split.Direction == direction && n.Split.Before.find(beforeID) != nil && n.Split.After.find(afterID) != nil {
			best = n.Split // deeper ones overwrite: the nearest wins
		}
		walk(n.Split.Before)
		walk(n.Split.After)
	}
	walk(l.Root)
	if best == nil {
		return false, notFound("no %s split between those blocks", direction)
	}
	if best.Ratio == ratio {
		return false, nil
	}
	best.Ratio = ratio
	return true, nil
}

// SwapBlocks exchanges two blocks' places (in any windows).
func (s *Session) SwapBlocks(a, b string) (bool, error) {
	w1, _, n1 := s.Placement(a)
	w2, _, n2 := s.Placement(b)
	if n1 == nil || n2 == nil {
		return false, notFound("block not found in a window")
	}
	if n1 == n2 {
		return false, nil
	}
	n1.BlockID, n2.BlockID = n2.BlockID, n1.BlockID
	for _, w := range []*Window{w1, w2} {
		switch w.Focused {
		case a:
			w.Focused = b
		case b:
			w.Focused = a
		}
		// A zoom stays with its block (fixZooms ends one the swap moved
		// out of the tiled layer, or put another tiled block in focus).
		w.fixZooms()
		if w1 == w2 {
			break
		}
	}
	return true, nil
}

// MoveBlock takes a block from where it is and splits the anchor's leaf with
// it (in the anchor's window and layer). It returns the split it made.
func (s *Session) MoveBlock(blockID, anchor, direction, side string, ratio float64) (string, error) {
	if s.Blocks[blockID] == nil {
		return "", notFound("block not found")
	}
	if blockID == anchor {
		return "", badRequest("a block cannot be its own anchor")
	}
	if direction == "" {
		direction = "horizontal"
	}
	if direction != "horizontal" && direction != "vertical" {
		return "", badRequest("invalid split direction %q", direction)
	}
	if side == "" {
		side = "after"
	}
	if side != "before" && side != "after" {
		return "", badRequest("invalid split side %q", side)
	}
	if ratio == 0 {
		ratio = 0.5
	}
	if !validRatio(ratio) {
		return "", badRequest("ratio must be between zero and one")
	}
	if w, _, _ := s.Placement(anchor); w == nil {
		return "", notFound("anchor block not found")
	}
	sw, sl, _ := s.Placement(blockID)
	wasFocused := sw != nil && sw.Focused == blockID
	if sw != nil {
		s.unplace(sw, sl, blockID)
	}
	w, _, leaf := s.Placement(anchor)
	old := &Node{BlockID: leaf.BlockID}
	moved := &Node{BlockID: blockID}
	sp := &Split{ID: NewID("split"), Direction: direction, Ratio: ratio, Before: old, After: moved}
	if side == "before" {
		sp.Before, sp.After = moved, old
	}
	leaf.BlockID, leaf.Split = "", sp
	if sw != nil && sw != w && len(sw.Blocks()) == 0 {
		s.dropWindow(sw)
	}
	if wasFocused {
		s.focus(w, blockID)
	}
	return sp.ID, nil
}

// ZoomBlock zooms a block (the window's focused one if none) or unzooms; zoom
// nil toggles.
func (s *Session) ZoomBlock(windowID, blockID string, zoom *bool) (string, bool, bool, error) {
	w := s.Window(windowID)
	if windowID != "" && w == nil {
		return "", false, false, notFound("window not found")
	}
	if blockID != "" {
		pw, _, _ := s.Placement(blockID)
		if pw == nil {
			return "", false, false, notFound("block not found in a window")
		}
		if w != nil && pw != w {
			return "", false, false, badRequest("block is not in the requested window")
		}
		w = pw
	}
	if w == nil {
		if w = s.ActiveWindow(); w == nil {
			return "", false, false, notFound("window not found")
		}
	}
	if blockID == "" {
		blockID = w.Focused
	}
	// Each layer kind has its own zoom; this changes the target's.
	l := w.layerOf(blockID)
	if l == nil {
		return "", false, false, notFound("block not found in a window")
	}
	slot := &w.Zoomed
	if l.Kind == "floating" {
		slot = &w.FloatZoomed
	}
	z := *slot != blockID
	if zoom != nil {
		z = *zoom
	}
	changed := false
	if z {
		if w.Focused != blockID {
			w.Focused = blockID
			w.fixZooms()
			changed = true
		}
		if *slot != blockID {
			*slot = blockID
			changed = true
		}
	} else if *slot != "" {
		blockID = *slot
		*slot = ""
		changed = true
	}
	return blockID, z, changed, nil
}

// FocusBlock focuses a block, making its window active. Focusing another
// block ends a zoom.
func (s *Session) FocusBlock(blockID string) (bool, error) {
	w, _, _ := s.Placement(blockID)
	if w == nil {
		return false, notFound("block %s not found in any window", blockID)
	}
	return s.focus(w, blockID), nil
}

func (s *Session) focus(w *Window, blockID string) bool {
	changed := false
	if w.Focused != blockID {
		w.Focused = blockID
		w.fixZooms()
		changed = true
	}
	if s.Active != w.ID {
		s.Active = w.ID
		changed = true
	}
	return changed
}

// SetBlockLabel names a block.
func (s *Session) SetBlockLabel(blockID, label string) (bool, error) {
	b := s.Blocks[blockID]
	if b == nil {
		return false, notFound("block not found")
	}
	if b.Label == label {
		return false, nil
	}
	b.Label = label
	return true, nil
}
