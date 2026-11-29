package model

import "slices"

// Taking blocks and windows out of a session and putting them back where
// they were, for undoing a close (Rex API revision 20).

// Place is where a block was in its window when it was taken out.
type Place struct {
	WindowID string
	// Window is the window itself, when taking the block out emptied it
	// and it went; WindowIndex its place among the session's windows.
	Window      *Window
	WindowIndex int
	LayerID     string
	LayerKind   string
	LayerIndex  int
	Bounds      Rect
	State       string
	// Split is the split the block was half of (nil if it was its layer's
	// only block); Before, whether it was the split's before side; Sibling,
	// the block or split ID of the other side, which took the split's place.
	Split   *Split
	Before  bool
	Sibling string
}

// TakeBlock takes a placed block out of its window, keeping it, and says
// where it was. A window it leaves empty goes, as on a close.
func (s *Session) TakeBlock(blockID string) (Place, *Block, error) {
	b := s.Blocks[blockID]
	w, l, _ := s.Placement(blockID)
	if b == nil || w == nil {
		return Place{}, nil, notFound("block %s not found in any window", blockID)
	}
	p := Place{WindowID: w.ID, WindowIndex: slices.Index(s.Windows, w), LayerID: l.ID, LayerKind: l.Kind,
		LayerIndex: slices.Index(w.Layers, l), Bounds: l.Bounds, State: l.State}
	if parent := l.Root.parentOf(blockID); parent != nil {
		sp := parent.Split
		p.Split = &Split{ID: sp.ID, Direction: sp.Direction, Ratio: sp.Ratio}
		sibling := sp.After
		if sp.After.BlockID == blockID && sp.After.Split == nil {
			sibling = sp.Before
		} else {
			p.Before = true
		}
		p.Sibling = sibling.id()
	}
	delete(s.Blocks, blockID)
	s.unplace(w, l, blockID)
	if len(w.Blocks()) == 0 {
		s.dropWindow(w)
		p.Window = w
	}
	return p, b, nil
}

// PutBlock puts a block taken out with TakeBlock back where it was, and
// focuses it: its window becomes the active one, and a zoom on another
// block there ends. If its place is gone (its window, or the pane beside
// it), it comes back in a new window at the end. It returns the window.
func (s *Session) PutBlock(b *Block, p Place) *Window {
	s.Blocks[b.ID] = b
	leaf := &Node{BlockID: b.ID}
	if w := p.Window; w != nil && s.Window(w.ID) == nil {
		// The window went with it: back at its place, the block in its layer.
		if l := w.layerByID(p.LayerID); l != nil && l.Root == nil {
			l.Root = leaf
		} else {
			w.Layers = slices.Insert(w.Layers, min(p.LayerIndex, len(w.Layers)),
				&Layer{ID: p.LayerID, Kind: p.LayerKind, Bounds: p.Bounds, State: p.State, Root: leaf})
		}
		s.Windows = slices.Insert(s.Windows, min(max(p.WindowIndex, 0), len(s.Windows)), w)
		w.Zoomed, w.FloatZoomed, w.Focused = "", "", ""
		s.focus(w, b.ID)
		return w
	}
	w := s.Window(p.WindowID)
	if w != nil && s.putInWindow(w, leaf, p) {
		s.focus(w, b.ID)
		return w
	}
	// Its place is gone.
	id := NewID("window")
	label := DefaultWindowLabel(id)
	if w := p.Window; w != nil {
		label = w.Label
	}
	nw := &Window{ID: id, Label: label, Focused: b.ID,
		Layers: []*Layer{{ID: NewID("layer"), Kind: "tiled", Bounds: Full, Root: leaf}}}
	s.Windows = append(s.Windows, nw)
	s.focus(nw, b.ID)
	return nw
}

func (s *Session) putInWindow(w *Window, leaf *Node, p Place) bool {
	l := w.layerByID(p.LayerID)
	if p.Split == nil {
		// Its layer's only block: a floating layer comes back with it; a
		// tiled one is back only if still empty.
		if l == nil && p.LayerKind == "floating" {
			w.Layers = slices.Insert(w.Layers, min(p.LayerIndex, len(w.Layers)),
				&Layer{ID: p.LayerID, Kind: "floating", Bounds: p.Bounds, State: p.State, Root: leaf})
			return true
		}
		if l != nil && l.Root == nil {
			l.Root = leaf
			return true
		}
		return false
	}
	if l == nil {
		return false
	}
	n := l.Root.byID(p.Sibling)
	if n == nil {
		return false
	}
	other := &Node{BlockID: n.BlockID, Split: n.Split}
	sp := &Split{ID: p.Split.ID, Direction: p.Split.Direction, Ratio: p.Split.Ratio, Before: other, After: leaf}
	if p.Before {
		sp.Before, sp.After = leaf, other
	}
	n.BlockID, n.Split = "", sp
	return true
}

// TakeWindow takes a window out of the session, keeping it as it is, and
// gives its place among the windows and its blocks.
func (s *Session) TakeWindow(id string) (*Window, int, map[string]*Block, error) {
	w := s.Window(id)
	if w == nil {
		return nil, 0, nil, notFound("window not found")
	}
	i := slices.Index(s.Windows, w)
	blocks := map[string]*Block{}
	for _, b := range w.Blocks() {
		blocks[b] = s.Blocks[b]
		delete(s.Blocks, b)
	}
	s.dropWindow(w)
	return w, i, blocks, nil
}

// PutWindow puts a window taken out with TakeWindow back at its place, as
// the active window. Blocks no longer among blocks (closed meanwhile) are
// left out of it; it returns false if none are left.
func (s *Session) PutWindow(w *Window, index int, blocks map[string]*Block) bool {
	for _, id := range w.Blocks() {
		if blocks[id] == nil {
			for _, l := range w.Layers {
				if l.Root.find(id) != nil {
					s.unplace(w, l, id)
					break
				}
			}
		}
	}
	if len(w.Blocks()) == 0 {
		return false
	}
	for id, b := range blocks {
		s.Blocks[id] = b
	}
	s.Windows = slices.Insert(s.Windows, min(max(index, 0), len(s.Windows)), w)
	s.Active = w.ID
	return true
}

func (w *Window) layerByID(id string) *Layer {
	for _, l := range w.Layers {
		if l.ID == id {
			return l
		}
	}
	return nil
}

// id: a node's block ID, or its split's.
func (n *Node) id() string {
	if n.Split != nil {
		return n.Split.ID
	}
	return n.BlockID
}

// byID finds the node that is a block or split with this ID.
func (n *Node) byID(id string) *Node {
	if n == nil {
		return nil
	}
	if n.id() == id {
		return n
	}
	if n.Split == nil {
		return nil
	}
	if f := n.Split.Before.byID(id); f != nil {
		return f
	}
	return n.Split.After.byID(id)
}

// parentOf finds the split node a block is directly a half of.
func (n *Node) parentOf(blockID string) *Node {
	if n == nil || n.Split == nil {
		return nil
	}
	for _, c := range []*Node{n.Split.Before, n.Split.After} {
		if c.Split == nil && c.BlockID == blockID {
			return n
		}
	}
	if f := n.Split.Before.parentOf(blockID); f != nil {
		return f
	}
	return n.Split.After.parentOf(blockID)
}
