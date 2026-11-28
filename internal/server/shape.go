package server

import (
	"slices"
	"time"

	"github.com/undefinedopcode/atlantis/internal/model"
)

// A session's structural events, as Rex sends them (probed on Rex
// 0.1.0-snapshot.2705): what a change did to the session's windows and
// blocks, worked out by comparing the session with how it was at the last
// look, and sent before the session_view_changed for the change:
//
//   - block_created for each new block, in layout order (detached ones
//     last), each followed by block_owner_changed (reason create) when its
//     creator owns it;
//   - window_closed, then window_created and window_label_changed;
//   - active_window_changed when another window is active, with no
//     window_id when none is.
//
// A block is announced once: one held for an undo stays announced, so
// putting it back sends nothing for it, and block_closed (sent where the
// block's program ends, after the view change: blocksClosedLocked) ends
// it. Moving a window to another session closes its blocks here and
// creates them there.

type shape struct {
	windows []shapeWindow
	active  string
	blocks  map[string]bool // announced and not yet closed
}

type shapeWindow struct{ id, label string }

func shapeWindows(v *model.Session) []shapeWindow {
	out := make([]shapeWindow, len(v.Windows))
	for i, w := range v.Windows {
		out[i] = shapeWindow{w.ID, w.Label}
	}
	return out
}

// noteShapeLocked takes a session as it is, announcing nothing: a new
// session's first windows, or one restored or put back.
func (s *Server) noteShapeLocked(v *model.Session) {
	sh := &shape{windows: shapeWindows(v), active: v.Active, blocks: map[string]bool{}}
	for id := range v.Blocks {
		sh.blocks[id] = true
	}
	s.shapes[v.ID] = sh
}

// shapeEventsLocked announces what changed in a session's windows and
// blocks since the last look.
func (s *Server) shapeEventsLocked(v *model.Session) {
	sh := s.shapes[v.ID]
	if sh == nil {
		s.noteShapeLocked(v)
		return
	}
	for _, id := range s.blockOrder(v) {
		if sh.blocks[id] {
			continue
		}
		sh.blocks[id] = true
		s.sessionEventLocked(v.ID, "block_created", object{"block_id": id})
		if owner := blockOwner(v.Blocks[id]); owner != "" {
			s.sessionEventLocked(v.ID, "block_owner_changed", object{"block_id": id, "owner": owner, "reason": "create"})
		}
	}
	windows := shapeWindows(v)
	was := map[string]string{}
	for _, w := range sh.windows {
		was[w.id] = w.label
	}
	for _, w := range sh.windows {
		if !slices.ContainsFunc(windows, func(n shapeWindow) bool { return n.id == w.id }) {
			s.sessionEventLocked(v.ID, "window_closed", object{"window_id": w.id})
		}
	}
	for _, w := range windows {
		label, ok := was[w.id]
		switch {
		case !ok:
			s.sessionEventLocked(v.ID, "window_created", object{"window_id": w.id, "label": w.label})
		case label != w.label:
			s.sessionEventLocked(v.ID, "window_label_changed", object{"window_id": w.id, "label": w.label})
		}
	}
	if v.Active != sh.active {
		ev := object{}
		if v.Active != "" {
			ev["window_id"] = v.Active
		}
		s.sessionEventLocked(v.ID, "active_window_changed", ev)
	}
	sh.windows, sh.active = windows, v.Active
}

// blocksClosedLocked announces blocks gone for good (block_closed).
func (s *Server) blocksClosedLocked(sessionID string, ids []string) {
	sh := s.shapes[sessionID]
	for _, id := range ids {
		if sh != nil {
			delete(sh.blocks, id)
		}
		s.sessionEventLocked(sessionID, "block_closed", object{"block_id": id})
	}
}

// Clients joining and leaving a session (session.attach and its end), as
// Rex sends them to everyone listening to the session.

func (s *Server) clientConnectedLocked(c *client, v *model.Session) {
	s.sessionEventLocked(v.ID, "client_connected", object{"client_id": c.id, "principal": principalView(c),
		"connected_at": time.Now().UTC().Format(time.RFC3339Nano)})
}

func (s *Server) clientDisconnectedLocked(c *client, sessionID string) {
	s.sessionEventLocked(sessionID, "client_disconnected", object{"client_id": c.id, "principal": principalView(c)})
}

// connectionChangedLocked: an attached client's connection was lost, or is
// back (client_connection_changed in each session it is attached to).
func (s *Server) connectionChangedLocked(c *client, sessionID string) {
	ev := object{"client_id": c.id, "principal": principalView(c), "connection_state": "connected"}
	if c.conn == nil {
		ev["connection_state"] = "lost"
		ev["connection_lost_at"] = c.lostAt.UTC().Format(time.RFC3339Nano)
	}
	s.sessionEventLocked(sessionID, "client_connection_changed", ev)
}
