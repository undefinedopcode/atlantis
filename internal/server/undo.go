package server

import (
	"slices"
	"time"

	"github.com/undefinedopcode/atlantis/pkg/model"
)

// Undoing closes (Rex API revision 20). A block.close, session.close_window
// or session.destroy that asks to be undoable, from a client attached to
// the session, holds what it closed for about a minute, out of sight with
// its programs running, and client.undo_close puts it back as it was.

// holdFor is how long a close stays undoable; maxHeld, how many closes a
// client's history keeps (an older one is freed).
var holdFor = time.Minute

const maxHeld = 32

type holdKind int

const (
	heldBlock holdKind = iota
	heldWindow
	heldSession
)

// held is one close that can still be undone.
type held struct {
	kind   holdKind
	client string         // the client that closed it, and alone can undo it
	v      *model.Session // its session (for heldSession, hidden)
	// heldBlock
	block *model.Block
	place model.Place
	// heldWindow
	window *model.Window
	index  int // the window's, or for heldSession the session's, place
	blocks map[string]*model.Block
	timer  *time.Timer
	done   bool
}

// holdLocked adds a close to its client's history, to be freed when its
// time runs out.
func (s *Server) holdLocked(h *held) {
	list := append(s.undo[h.client], h)
	for len(list) > maxHeld {
		old := list[0]
		list = list[1:]
		s.undo[h.client] = list
		s.freeLocked(old)
	}
	s.undo[h.client] = list
	h.timer = time.AfterFunc(holdFor, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !h.done && !s.closed {
			s.freeLocked(h)
		}
	})
}

// dropHoldLocked takes a close out of its client's history.
func (s *Server) dropHoldLocked(h *held) {
	h.done = true
	if h.timer != nil {
		h.timer.Stop()
	}
	list := s.undo[h.client]
	if i := slices.Index(list, h); i >= 0 {
		s.undo[h.client] = slices.Delete(list, i, i+1)
	}
	if len(s.undo[h.client]) == 0 {
		delete(s.undo, h.client)
	}
}

// freeLocked ends a held close for good: its programs end, and block_closed
// goes out for its blocks (not for a hidden session's: it was destroyed).
func (s *Server) freeLocked(h *held) {
	if h.done {
		return
	}
	s.dropHoldLocked(h)
	switch h.kind {
	case heldBlock:
		closeImpl(h.block)
		s.blocksClosedLocked(h.v.ID, []string{h.block.ID})
	case heldWindow:
		for _, id := range h.window.Blocks() {
			if b := h.blocks[id]; b != nil {
				closeImpl(b)
				s.blocksClosedLocked(h.v.ID, []string{id})
			}
		}
	case heldSession:
		for _, b := range h.v.Blocks {
			closeImpl(b)
		}
		// The client's closes in it go with it.
		for _, o := range slices.Clone(s.undo[h.client]) {
			if o.v == h.v {
				s.freeLocked(o)
			}
		}
		return
	}
	// A session emptied by the close stays (as Rex keeps it) when the close
	// can no longer be undone.
}

// freeHoldsLocked frees the held closes that match.
func (s *Server) freeHoldsLocked(match func(*held) bool) {
	for _, list := range s.undo {
		for _, h := range slices.Clone(list) {
			if match(h) {
				s.freeLocked(h)
			}
		}
	}
}

// heldExitedLocked: a held block's program ended. A held block or window
// loses it; a hidden session whose windows have all gone is freed.
func (s *Server) heldExitedLocked(blockID string) {
	for _, list := range s.undo {
		for _, h := range slices.Clone(list) {
			switch {
			case h.kind == heldBlock && h.block.ID == blockID:
				s.freeLocked(h)
				return
			case h.kind == heldWindow && h.blocks[blockID] != nil:
				closeImpl(h.blocks[blockID])
				delete(h.blocks, blockID)
				s.blocksClosedLocked(h.v.ID, []string{blockID})
				if len(h.blocks) == 0 {
					s.dropHoldLocked(h)
				}
				return
			case h.kind == heldSession && h.v.Blocks[blockID] != nil:
				closeImpl(h.v.Blocks[blockID])
				h.v.RemoveBlock(blockID)
				if len(h.v.Windows) == 0 {
					s.freeLocked(h)
				}
				return
			}
		}
	}
}

// closeBlockLocked is block.close. Undoable, from a client attached to the
// session, a block in a window is held rather than closed.
func (s *Server) closeBlockLocked(c *client, v *model.Session, b *model.Block, undoable bool) object {
	if w, _, _ := v.Placement(b.ID); undoable && w != nil && c.attached[v.ID] {
		place, _, err := v.TakeBlock(b.ID)
		if err == nil {
			if t := termOf(b); t != nil {
				t.EndStreams()
			}
			s.holdLocked(&held{kind: heldBlock, client: c.id, v: v, block: b, place: place})
			s.changedLocked(v)
			return object{"block_id": b.ID, "revision": v.Revision}
		}
	}
	s.closeBlocksLocked(v, []string{b.ID})
	v.RemoveBlock(b.ID)
	s.afterRemovalLocked(v)
	s.blocksClosedLocked(v.ID, []string{b.ID})
	return object{"block_id": b.ID, "revision": v.Revision}
}

// closeWindowLocked is session.close_window, held as closeBlockLocked's.
func (s *Server) closeWindowLocked(c *client, v *model.Session, windowID string, undoable bool) (object, error) {
	if undoable && c.attached[v.ID] {
		w, i, blocks, err := v.TakeWindow(windowID)
		if err != nil {
			return nil, err
		}
		for _, b := range blocks {
			if t := termOf(b); t != nil {
				t.EndStreams()
			}
		}
		s.holdLocked(&held{kind: heldWindow, client: c.id, v: v, window: w, index: i, blocks: blocks})
		return s.changedLocked(v), nil
	}
	ids, err := v.CloseWindow(windowID)
	if err != nil {
		return nil, err
	}
	s.closeBlocksLocked(v, ids)
	r := s.changedLocked(v)
	s.blocksClosedLocked(v.ID, ids)
	return r, nil
}

// destroySessionLocked is session.destroy. Undoable, from a client attached
// with session.attach or session.bootstrap, a session with a window is
// hidden rather than closed: destroyed to everyone, its programs running.
func (s *Server) destroySessionLocked(c *client, v *model.Session, undoable bool) {
	if !undoable || !c.attached[v.ID] || len(v.Windows) == 0 {
		s.destroyLocked(v)
		return
	}
	i := slices.Index(s.sessions, v)
	// Other clients' closes in it are freed; the caller's stay under this.
	s.freeHoldsLocked(func(h *held) bool { return h.v == v && h.client != c.id })
	s.disconnectAllLocked(v)
	s.unlistLocked(v)
	for _, b := range v.Blocks {
		if t := termOf(b); t != nil {
			t.EndStreams()
		}
	}
	s.holdLocked(&held{kind: heldSession, client: c.id, v: v, index: i})
}

// undoCloseLocked is client.undo_close: the caller's newest close that can
// still be undone, put back.
func (s *Server) undoCloseLocked(c *client, a object) (any, error) {
	if _, ok := a["client_id"]; ok {
		return nil, bad("client.undo_close undoes the calling client's own closes")
	}
	list := s.undo[c.id]
	if len(list) == 0 {
		return nil, missing("nothing to undo")
	}
	h := list[len(list)-1]
	s.dropHoldLocked(h)
	v := h.v
	owner := ""
	if c.attached[v.ID] {
		owner = c.id
	}
	var w *model.Window
	var back []*model.Block // to the caller, once they are back
	switch h.kind {
	case heldBlock:
		w = v.PutBlock(h.block, h.place)
		back = append(back, h.block)
	case heldWindow:
		if !v.PutWindow(h.window, h.index, h.blocks) {
			return nil, missing("nothing to undo")
		}
		w = h.window
		for _, id := range w.Blocks() {
			if b := h.blocks[id]; b != nil {
				back = append(back, b)
			}
		}
	case heldSession:
		if len(v.Windows) == 0 {
			s.freeLocked(h)
			return nil, missing("the session's programs have all ended")
		}
		// Back at its place in the list, as it was, attached to no one and
		// owned by no one.
		for _, b := range v.Blocks {
			if t := termOf(b); t != nil {
				t.SetOwner("")
			}
			b.Owner = ""
		}
		s.sessions = slices.Insert(s.sessions, min(h.index, len(s.sessions)), v)
		s.noteShapeLocked(v)
		s.emitLocked("session_created", object{"session": object{"session_id": v.ID, "label": v.Label}})
		if s.sessions[len(s.sessions)-1] != v {
			s.emitLocked("session_moved", object{"session_id": v.ID})
		}
		out := object{"session_id": v.ID}
		if aw := v.ActiveWindow(); aw != nil {
			out["window_id"] = aw.ID
			if aw.Focused != "" {
				out["block_id"] = aw.Focused
			}
		}
		return out, nil
	}
	s.changedLocked(v)
	// Then the caller takes them, as on Rex: block_owner_changed (take, no
	// previous owner: a held block is no one's) and another view change.
	owned := false
	for _, b := range back {
		s.setOwnerLocked(v, b, "", "")
		if owner != "" {
			s.setOwnerLocked(v, b, owner, "take")
			owned = true
		}
	}
	if owned {
		s.changedLocked(v)
	}
	s.recordFocusLocked(c, v)
	out := object{"session_id": v.ID, "window_id": w.ID}
	if w.Focused != "" {
		out["block_id"] = w.Focused
	}
	return out, nil
}

// setOwnerLocked gives a block an owner ("" for none). A change is
// announced as Rex does, block_owner_changed with the owner, the previous
// one and why: create, take, request, disown, disconnect (a detach, or a
// command line's end), lost (a connection dropped) or restore (it came
// back). No reason: changed without a word (a block made or moved here is
// announced as created).
func (s *Server) setOwnerLocked(v *model.Session, b *model.Block, owner, reason string) {
	previous := blockOwner(b)
	if t := termOf(b); t != nil {
		t.SetOwner(owner)
	}
	b.Owner = owner
	if t := tunnelOf(b); t != nil {
		t.setOwner(owner)
	}
	if previous == owner || reason == "" {
		return
	}
	ev := object{"block_id": b.ID, "reason": reason}
	if owner != "" {
		ev["owner"] = owner
	}
	if previous != "" {
		ev["previous"] = previous
	}
	s.sessionEventLocked(v.ID, "block_owner_changed", ev)
}
