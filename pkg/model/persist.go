package model

import (
	"errors"
	"slices"
)

// Saved is a session's structure, for keeping across restarts: its windows,
// layers and splits as they are, and its blocks without what runs them.
// RestoreJump is how far a restored session's revision moves past the saved
// one: more changes than any session sees between two saves.
const RestoreJump = 1 << 20

type Saved struct {
	ID     string `json:"id"`
	Label  string `json:"label,omitempty"`
	Active string `json:"active,omitempty"`
	// Revision: the view's revision when saved (see Restore).
	Revision uint64       `json:"revision,omitempty"`
	Windows  []*Window    `json:"windows"`
	Blocks   []SavedBlock `json:"blocks"`
}

// SavedBlock is a block; Extra is what its creator keeps (a terminal's
// directory, size and scrollback).
type SavedBlock struct {
	ID      string         `json:"id"`
	Label   string         `json:"label,omitempty"`
	Flavor  string         `json:"flavor"`
	Creator string         `json:"creator"`
	Extra   map[string]any `json:"extra,omitempty"`
	// Detached: in no window (a tunnel), restored as one.
	Detached bool `json:"detached,omitempty"`
}

// Save copies the session's structure; extra gives each block's Extra.
func (s *Session) Save(extra func(*Block) map[string]any) Saved {
	return s.SaveWith(extra, nil)
}

// SaveWith is Save, keeping too the blocks in no window that keepDetached
// chooses.
func (s *Session) SaveWith(extra func(*Block) map[string]any, keepDetached func(*Block) bool) Saved {
	out := Saved{ID: s.ID, Label: s.Label, Active: s.Active, Revision: s.Revision}
	for _, w := range s.Windows {
		cw := *w
		cw.Layers = nil
		for _, l := range w.Layers {
			cl := *l
			cl.Root = l.Root.clone()
			cw.Layers = append(cw.Layers, &cl)
		}
		out.Windows = append(out.Windows, &cw)
		for _, id := range w.Blocks() {
			b := s.Blocks[id]
			if b == nil {
				continue
			}
			sb := SavedBlock{ID: b.ID, Label: b.Label, Flavor: b.Flavor, Creator: b.Creator}
			if extra != nil {
				sb.Extra = extra(b)
			}
			out.Blocks = append(out.Blocks, sb)
		}
	}
	if keepDetached != nil {
		placed := map[string]bool{}
		for _, sb := range out.Blocks {
			placed[sb.ID] = true
		}
		var ids []string
		for id, b := range s.Blocks {
			if !placed[id] && keepDetached(b) {
				ids = append(ids, id)
			}
		}
		slices.Sort(ids)
		for _, id := range ids {
			b := s.Blocks[id]
			sb := SavedBlock{ID: b.ID, Label: b.Label, Flavor: b.Flavor, Creator: b.Creator, Detached: true}
			if extra != nil {
				sb.Extra = extra(b)
			}
			out.Blocks = append(out.Blocks, sb)
		}
	}
	return out
}

func (n *Node) clone() *Node {
	if n == nil {
		return nil
	}
	c := &Node{BlockID: n.BlockID}
	if n.Split != nil {
		sp := *n.Split
		sp.Before, sp.After = n.Split.Before.clone(), n.Split.After.clone()
		c.Split = &sp
	}
	return c
}

// Restore rebuilds a saved session, its blocks without Impl. Anything that
// doesn't hold together is dropped: blocks not placed exactly once, splits
// missing a side, windows left with nothing.
func (sv Saved) Restore() (*Session, error) {
	if sv.ID == "" {
		return nil, errors.New("a saved session needs an id")
	}
	known := map[string]SavedBlock{}
	for _, b := range sv.Blocks {
		if b.ID != "" {
			known[b.ID] = b
		}
	}
	// A restored view's revision jumps above every one the session had
	// (Rex's rule), so a client's view from before the restart compares as
	// older. It's saved now and then, so it jumps well past the last save.
	s := &Session{ID: sv.ID, Label: sv.Label, Blocks: map[string]*Block{}, Revision: sv.Revision + RestoreJump}
	placed := map[string]bool{}
	var keep func(n *Node) *Node
	keep = func(n *Node) *Node {
		if n == nil {
			return nil
		}
		if n.Split == nil {
			b, ok := known[n.BlockID]
			if !ok || placed[n.BlockID] {
				return nil
			}
			placed[n.BlockID] = true
			s.Blocks[b.ID] = &Block{ID: b.ID, Label: b.Label, Flavor: b.Flavor, Creator: b.Creator}
			return &Node{BlockID: b.ID}
		}
		sp := *n.Split
		sp.Before, sp.After = keep(n.Split.Before), keep(n.Split.After)
		switch {
		case sp.Before == nil:
			return sp.After
		case sp.After == nil:
			return sp.Before
		}
		if !validRatio(sp.Ratio) {
			sp.Ratio = 0.5
		}
		if sp.Direction != "horizontal" && sp.Direction != "vertical" {
			sp.Direction = "horizontal"
		}
		if sp.ID == "" {
			sp.ID = NewID("split")
		}
		return &Node{Split: &sp}
	}
	for _, w := range sv.Windows {
		if w == nil || w.ID == "" {
			continue
		}
		nw := &Window{ID: w.ID, Label: w.Label}
		tiled := false
		for _, l := range w.Layers {
			if l == nil || l.ID == "" {
				continue
			}
			nl := &Layer{ID: l.ID, Kind: l.Kind, Bounds: l.Bounds, State: l.State, Root: keep(l.Root)}
			if nl.Kind == "tiled" {
				if tiled {
					continue
				}
				tiled = true
			} else if nl.Root == nil {
				continue // an empty floating layer
			}
			nw.Layers = append(nw.Layers, nl)
		}
		if !tiled {
			nw.Layers = append([]*Layer{{ID: NewID("layer"), Kind: "tiled", Bounds: Full}}, nw.Layers...)
		}
		blocks := nw.Blocks()
		if len(blocks) == 0 {
			continue
		}
		nw.Focused, nw.Zoomed, nw.FloatZoomed = w.Focused, w.Zoomed, w.FloatZoomed
		if !contains(blocks, nw.Focused) {
			nw.Focused = blocks[0]
		}
		nw.fixZooms()
		s.Windows = append(s.Windows, nw)
	}
	for _, b := range sv.Blocks {
		if b.Detached && b.ID != "" && !placed[b.ID] && s.Blocks[b.ID] == nil {
			s.Blocks[b.ID] = &Block{ID: b.ID, Label: b.Label, Flavor: b.Flavor, Creator: b.Creator}
		}
	}
	// A session with no windows comes back with none: a session lasts until
	// it is destroyed, emptied or not, as in Rex.
	s.Active = sv.Active
	if s.Window(s.Active) == nil {
		s.Active = ""
		if len(s.Windows) > 0 {
			s.Active = s.Windows[0].ID
		}
	}
	return s, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
