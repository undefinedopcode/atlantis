// Package model holds a Rex server's sessions: their windows, the layers in
// each window, the layout trees in each layer, and the blocks at the leaves.
// It is pure state with no I/O and no locking: the server serialises access.
//
// Shapes follow what Rex clients read (see docs/spec-notes.md): a window has
// one tiled layer, filling it, and any number of floating layers over it,
// bottom to top. Bounds and rects are fractions of the window.
package model

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Rect is a rectangle in fractions of a window.
type Rect struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
	W float64 `json:"w"`
	H float64 `json:"h"`
}

// Full is the whole window.
var Full = Rect{0, 0, 1, 1}

// MarshalJSON writes [x, y, w, h], as Rex sends rects and bounds.
func (r Rect) MarshalJSON() ([]byte, error) {
	return json.Marshal([4]float64{r.X, r.Y, r.W, r.H})
}

// UnmarshalJSON reads [x, y, w, h], or the {x, y, w, h} object that
// atlantis wrote before (state saved by older versions).
func (r *Rect) UnmarshalJSON(data []byte) error {
	var a []float64
	if err := json.Unmarshal(data, &a); err == nil {
		if len(a) != 4 {
			return fmt.Errorf("a rect is [x, y, w, h], not %d numbers", len(a))
		}
		*r = Rect{a[0], a[1], a[2], a[3]}
		return nil
	}
	var o struct{ X, Y, W, H float64 }
	if err := json.Unmarshal(data, &o); err != nil {
		return err
	}
	*r = Rect{o.X, o.Y, o.W, o.H}
	return nil
}

func (r Rect) Right() float64  { return r.X + r.W }
func (r Rect) Bottom() float64 { return r.Y + r.H }

// Node is a layout tree node: a block, or a split of two nodes.
type Node struct {
	BlockID string
	Split   *Split
}

// Split divides its rect between Before and After: side by side when
// Direction is "horizontal", stacked when "vertical". Ratio is Before's share.
type Split struct {
	ID        string
	Direction string
	Ratio     float64
	Before    *Node
	After     *Node
}

// Layer is a window's tiled layer (Kind "tiled", Bounds Full) or a floating
// one (Kind "floating"), placed by Bounds.
type Layer struct {
	ID     string
	Kind   string
	Bounds Rect
	State  string // "" or "normal"; "minimized" hides a floating layer
	Root   *Node  // nil: an empty tiled layer
}

// Window is a session's tab.
type Window struct {
	ID      string
	Label   string
	Focused string // the focused block
	// Zoomed is the tiled layer's zoomed block, drawn over the whole window
	// behind the floating layers; FloatZoomed a floating block zoomed over
	// everything, which is always the focused one (Rex API revision 21).
	Zoomed      string
	FloatZoomed string
	Layers      []*Layer
}

// Block is a pane's content. Impl is what runs it (a terminal), set by the
// server; the model only places blocks.
type Block struct {
	ID      string
	Label   string
	Flavor  string // e.g. com.superlogical.terminal.shell
	Creator string // e.g. com.superlogical.terminal
	Owner   string // the client that owns it, if any
	Impl    any
}

// Session is a set of windows and the blocks in them.
type Session struct {
	ID       string
	Label    string
	Windows  []*Window
	Active   string // the active window
	Blocks   map[string]*Block
	Revision uint64
}

// NewID makes an id with a prefix, e.g. "block:3f2a…", as Rex's look.
func NewID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s:%s-%s-%s-%s-%s", prefix, h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// DefaultWindowLabel is a window's label when it's given none, as Rex has
// it: "Window " and the last 8 hex digits of its id ("Window a7e7d8c3").
func DefaultWindowLabel(id string) string {
	if len(id) < 8 {
		return "Window " + id
	}
	return "Window " + id[len(id)-8:]
}

// Tiled is a window's tiled layer.
func (w *Window) Tiled() *Layer {
	for _, l := range w.Layers {
		if l.Kind == "tiled" {
			return l
		}
	}
	return nil
}

// Blocks is every block in a window: tiled first, then floating layers bottom
// to top, each in layout order.
func (w *Window) Blocks() []string {
	var out []string
	for _, l := range w.Layers {
		out = append(out, l.Root.blocks()...)
	}
	return out
}

func (n *Node) blocks() []string {
	if n == nil {
		return nil
	}
	if n.Split == nil {
		return []string{n.BlockID}
	}
	return append(n.Split.Before.blocks(), n.Split.After.blocks()...)
}

// find returns the leaf holding a block, or nil.
func (n *Node) find(blockID string) *Node {
	if n == nil {
		return nil
	}
	if n.Split == nil {
		if n.BlockID == blockID {
			return n
		}
		return nil
	}
	if f := n.Split.Before.find(blockID); f != nil {
		return f
	}
	return n.Split.After.find(blockID)
}

// remove takes a block's leaf out of a tree, its sibling taking the parent
// split's place. It returns the new root (nil if the tree was just that leaf)
// and whether the block was there.
func (n *Node) remove(blockID string) (*Node, bool) {
	if n == nil {
		return nil, false
	}
	if n.Split == nil {
		if n.BlockID == blockID {
			return nil, true
		}
		return n, false
	}
	if b, ok := n.Split.Before.remove(blockID); ok {
		if b == nil {
			return n.Split.After, true
		}
		n.Split.Before = b
		return n, true
	}
	if a, ok := n.Split.After.remove(blockID); ok {
		if a == nil {
			return n.Split.Before, true
		}
		n.Split.After = a
		return n, true
	}
	return n, false
}

// Window finds a window by id.
func (s *Session) Window(id string) *Window {
	for _, w := range s.Windows {
		if w.ID == id {
			return w
		}
	}
	return nil
}

// Placement finds where a block is: its window, layer and leaf.
func (s *Session) Placement(blockID string) (*Window, *Layer, *Node) {
	for _, w := range s.Windows {
		for _, l := range w.Layers {
			if n := l.Root.find(blockID); n != nil {
				return w, l, n
			}
		}
	}
	return nil, nil, nil
}

// Layer finds a layer by id, with its window and index.
func (s *Session) Layer(id string) (*Window, *Layer, int) {
	for _, w := range s.Windows {
		for i, l := range w.Layers {
			if l.ID == id {
				return w, l, i
			}
		}
	}
	return nil, nil, -1
}

// ActiveWindow is the active window, or the first.
func (s *Session) ActiveWindow() *Window {
	if w := s.Window(s.Active); w != nil {
		return w
	}
	if len(s.Windows) > 0 {
		return s.Windows[0]
	}
	return nil
}
