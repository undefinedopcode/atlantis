package server

import (
	"fmt"
	"slices"
	"sort"

	"github.com/undefinedopcode/atlantis/internal/model"
)

// Focus history (Rex API revision 19): the blocks focus was on most
// recently, newest first, for each principal, and focus_history.reverse to
// step back through them.

// maxHistory is how many blocks a history keeps.
const maxHistory = 64

type focusEntry struct {
	block, window, session string
	stamp                  uint64
}

// historyKey: whose history a client adds to. Rex shares one per principal
// and keeps none for an anonymous one; atlantis gives an anonymous client
// (one on a plain TCP listener, as Rex's app is) a history of its own.
func historyKey(c *client) string {
	if c.principal.Kind == "anonymous" || c.principal.Kind == "" {
		return "client " + c.id
	}
	return c.principal.Key()
}

// recordFocusLocked makes where a session's focus is the newest block in
// the caller's history. It runs after every session method a client
// calls, and after block.close.
func (s *Server) recordFocusLocked(c *client, v *model.Session) {
	w := v.ActiveWindow()
	if w == nil || w.Focused == "" {
		return
	}
	key := historyKey(c)
	h := s.history[key]
	if len(h) > 0 && h[0].block == w.Focused {
		return
	}
	h = slices.DeleteFunc(h, func(e focusEntry) bool { return e.block == w.Focused })
	s.historyStamp++
	h = slices.Insert(h, 0, focusEntry{block: w.Focused, window: w.ID, session: v.ID, stamp: s.historyStamp})
	if len(h) > maxHistory {
		h = h[:maxHistory]
	}
	s.history[key] = h
}

// reverseFocusLocked is focus_history.reverse: focus goes back to the
// newest block before the current one that the request allows.
func (s *Server) reverseFocusLocked(c *client, a object) (any, error) {
	if id := str(a, "session_id"); id != "" {
		if s.session(id) == nil {
			return nil, &apiError{"session_not_found", "session not found"}
		}
		if !c.attached[id] {
			return nil, &apiError{"conflict", "not attached to session " + id}
		}
	}
	var cursor uint64
	hasCursor := false
	if f, ok := a["cursor"].(float64); ok {
		if f < 0 || f != float64(uint64(f)) {
			return nil, bad("cursor must be a non-negative integer")
		}
		cursor, hasCursor = uint64(f), true
	}
	h := s.history[historyKey(c)]
	current := ""
	if len(h) > 0 {
		current = h[0].block
	}
	for i, e := range h {
		switch {
		case hasCursor && e.stamp >= cursor, !hasCursor && i == 0, e.block == current:
			continue
		case !matchID(a, "session_id", e.session), !matchID(a, "window_id", e.window),
			str(a, "not_session_id") == e.session, str(a, "not_window_id") == e.window:
			continue
		}
		v := s.session(e.session)
		if v == nil {
			continue
		}
		w, _, _ := v.Placement(e.block)
		if w == nil {
			continue // closed, or held
		}
		if changed, _ := v.FocusBlock(e.block); changed {
			s.changedLocked(v)
		}
		s.recordFocusLocked(c, v)
		return object{"reversed": true, "cursor": e.stamp, "session_id": v.ID, "window_id": w.ID,
			"block_id": e.block}, nil
	}
	return object{"reversed": false}, nil
}

// matchID: the request leaves key out, or names id.
func matchID(a object, key, id string) bool {
	want := str(a, key)
	return want == "" || want == id
}

// claimLocked puts a client at the back of a block's line: the clients
// that have claimed it, the most recent last. When its owner gives it up,
// the most recent connected one in line gets it.
func (s *Server) claimLocked(blockID, clientID string) {
	line := slices.DeleteFunc(s.lines[blockID], func(id string) bool { return id == clientID })
	s.lines[blockID] = append(line, clientID)
}

// disownLocked is session.disown_block.
func (s *Server) disownLocked(c *client, v *model.Session, a object) (any, error) {
	var ids []string
	raw, _ := a["block_ids"].([]any)
	for _, r := range raw {
		id, ok := r.(string)
		if !ok || v.Blocks[id] == nil {
			return nil, bad(fmt.Sprintf("block_ids: %v is not a block in the session", r))
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		for id := range v.Blocks {
			ids = append(ids, id)
		}
		sort.Strings(ids)
	}
	out := []any{}
	viewChanged := false
	for _, id := range ids {
		b := v.Blocks[id]
		line := slices.DeleteFunc(s.lines[id], func(x string) bool { return x == c.id })
		s.lines[id] = line
		owner := b.Owner
		if t := termOf(b); t != nil {
			owner = t.Owner()
		}
		if owner == c.id {
			next := ""
			for i := len(line) - 1; i >= 0; i-- {
				if s.connectedLocked(line[i]) {
					next = line[i]
					break
				}
			}
			s.setOwnerLocked(v, b, next)
			owner = next
			if w, _, _ := v.Placement(id); w != nil {
				viewChanged = true
			}
		}
		entry := object{"block_id": id}
		if owner != "" {
			entry["owner"] = owner
		}
		out = append(out, entry)
	}
	if viewChanged {
		s.changedLocked(v)
	}
	return object{"blocks": out}, nil
}

// transferWindowLocked is session.transfer_window: a window, its blocks
// running, moved to another session.
func (s *Server) transferWindowLocked(c *client, v *model.Session, a object) (any, error) {
	toID := str(a, "to_session_id")
	if toID == "" {
		return nil, bad("to_session_id is required")
	}
	if toID == v.ID {
		return nil, bad("to_session_id must be another session; session.move_window reorders a session's windows")
	}
	to := s.session(toID)
	if to == nil {
		return nil, &apiError{"session_not_found", "destination session " + toID + " not found"}
	}
	windowID := str(a, "window_id")
	if v.Window(windowID) == nil {
		return nil, missing("window " + windowID + " not found")
	}
	index := len(to.Windows)
	if before := str(a, "before_window_id"); before != "" {
		bw := to.Window(before)
		if bw == nil {
			return nil, missing("window " + before + " not found in the destination")
		}
		index = slices.Index(to.Windows, bw)
	}
	if len(to.Windows) >= maxWindows {
		return nil, &apiError{"conflict", "the destination has its maximum number of windows"}
	}
	w, _, blocks, err := v.TakeWindow(windowID)
	if err != nil {
		return nil, err
	}
	ids := w.Blocks()
	// Gone from where it was, as if closed; its streams there end.
	for _, id := range ids {
		if t := termOf(blocks[id]); t != nil {
			t.EndStreams()
		}
	}
	s.sessionEventLocked(v.ID, "window_closed", object{"window_id": w.ID})
	for _, id := range ids {
		s.sessionEventLocked(v.ID, "block_closed", object{"block_id": id})
	}
	// Arrived, owned by the caller if it is attached there.
	owner := ""
	if c.attached[to.ID] {
		owner = c.id
	}
	for id, b := range blocks {
		to.Blocks[id] = b
		s.setOwnerLocked(to, b, owner)
	}
	to.Windows = slices.Insert(to.Windows, index, w)
	if boolArg(a, "focus", false) || to.Active == "" {
		to.Active = w.ID
	}
	for _, id := range ids {
		s.sessionEventLocked(to.ID, "block_created", object{"block_id": id})
	}
	s.sessionEventLocked(to.ID, "window_created", object{"window_id": w.ID, "label": w.Label})
	toRev := s.changedLocked(to)["revision"]
	// The session it left: kept if it has blocks (or held closes) still.
	if len(v.Blocks) == 0 && !s.holdsInLocked(v) {
		s.destroyLocked(v)
		return object{"revision": v.Revision + 1, "to_revision": toRev}, nil
	}
	return object{"revision": s.changedLocked(v)["revision"], "to_revision": toRev}, nil
}
