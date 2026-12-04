package server

import (
	"slices"

	"github.com/undefinedopcode/atlantis/pkg/model"
)

// Block owners, as Rex has them. When the clients attached to a session
// want different things for a block (a terminal's size, its theme), the
// block follows its owner; a resize or set_theme from anyone else is kept
// for when it becomes the owner, and applies at once only if no client
// owns the block.
//
//   - A block a client creates while attached to its session is that
//     client's. (A new session's first blocks are no one's.)
//   - session.own_block claims blocks: take makes the caller the owner now;
//     request only of blocks with none. Either way the caller joins the
//     block's line.
//   - When the owner gives a block up (session.disown_block), detaches or
//     loses its connection, the block passes to the connected client in
//     line that claimed it most recently, a take ahead of every request, or
//     to no one. An owner whose connection dropped gets the block back when
//     it reconnects, unless the owner has changed again since.

// claim: a client in a block's line.
type claim struct {
	client string
	take   bool
}

// handBack: a block that passed on when its owner's connection dropped.
type handBack struct {
	client, to string
}

// claimLocked puts a client at the back of a block's line.
func (s *Server) claimLocked(blockID, clientID string, take bool) {
	line := slices.DeleteFunc(s.lines[blockID], func(c claim) bool { return c.client == clientID })
	s.lines[blockID] = append(line, claim{clientID, take})
}

// leaveLineLocked takes a client out of a block's line.
func (s *Server) leaveLineLocked(blockID, clientID string) {
	line := slices.DeleteFunc(s.lines[blockID], func(c claim) bool { return c.client == clientID })
	if len(line) == 0 {
		delete(s.lines, blockID)
	} else {
		s.lines[blockID] = line
	}
}

// nextOwnerLocked: who a block passes to from its owner: the most recent
// take in its line, else the most recent request, among the clients
// connected and attached to the session, other than except.
func (s *Server) nextOwnerLocked(v *model.Session, blockID, except string) string {
	line := s.lines[blockID]
	for _, takes := range []bool{true, false} {
		for i := len(line) - 1; i >= 0; i-- {
			c := line[i]
			if c.take != takes || c.client == except {
				continue
			}
			if o := s.clientByIDLocked(c.client); o != nil && o.conn != nil && o.attached[v.ID] {
				return c.client
			}
		}
	}
	return ""
}

func (s *Server) clientByIDLocked(id string) *client {
	for _, c := range s.clients {
		if c.id == id {
			return c
		}
	}
	return nil
}

// blockOwner: a block's owner ("" for none).
func blockOwner(b *model.Block) string {
	if t := termOf(b); t != nil {
		return t.Owner()
	}
	return b.Owner
}

// ownNewLocked: blocks a client just made are its, if it is attached.
func (s *Server) ownNewLocked(c *client, v *model.Session, ids []string) {
	if !c.attached[v.ID] {
		return
	}
	for _, id := range ids {
		b := v.Blocks[id]
		if b == nil {
			continue
		}
		if t := termOf(b); t != nil {
			t.SetOwner(c.id)
		}
		b.Owner = c.id
		if t := tunnelOf(b); t != nil {
			t.setOwner(c.id)
		}
		s.claimLocked(id, c.id, true)
	}
}

// passOnLocked: the blocks a client owns in a session pass to the next in
// line, as it detaches (keep false) or loses its connection (keep true: it
// gets them back if it returns). It leaves their lines when it detaches.
// reason is block_owner_changed's: disconnect or lost.
func (s *Server) passOnLocked(c *client, v *model.Session, keep bool, reason string) {
	ids := make([]string, 0, len(v.Blocks))
	for id := range v.Blocks {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	viewChanged := false
	for _, id := range ids {
		b := v.Blocks[id]
		if blockOwner(b) == c.id {
			next := s.nextOwnerLocked(v, id, c.id)
			s.setOwnerLocked(v, b, next, reason)
			if keep {
				s.handBacks[id] = handBack{c.id, next}
			}
			if w, _, _ := v.Placement(id); w != nil {
				viewChanged = true
			}
		}
		if !keep {
			s.leaveLineLocked(id, c.id)
		}
	}
	if viewChanged {
		s.changedLocked(v)
	}
}

// connectionLostLocked: a client's connection dropped. What it asked of
// terminals is forgotten, and its blocks pass on: until it returns
// (client_connection_changed, lost, in each session it is attached to), or
// for good when it is gone (a command line, whose connection is its life:
// client_disconnected after).
func (s *Server) connectionLostLocked(c *client, gone bool) {
	for _, v := range s.sessions {
		for _, b := range v.Blocks {
			if t := termOf(b); t != nil {
				t.ForgetClient(c.id)
			}
		}
		if !c.attached[v.ID] {
			continue
		}
		if gone {
			s.passOnLocked(c, v, false, "disconnect")
			s.clientDisconnectedLocked(c, v.ID)
		} else {
			s.connectionChangedLocked(c, v.ID)
			s.passOnLocked(c, v, true, "lost")
		}
	}
}

// reconnectedLocked: a client is back (client_connection_changed,
// connected, in each session it is attached to); blocks that passed on when
// it left return to it, unless their owner has changed since.
func (s *Server) reconnectedLocked(c *client) {
	var ids []string
	for id, h := range s.handBacks {
		if h.client == c.id {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, v := range s.sessions {
		if !c.attached[v.ID] {
			continue
		}
		s.connectionChangedLocked(c, v.ID)
		viewChanged := false
		for _, id := range ids {
			b := v.Blocks[id]
			if b == nil {
				continue
			}
			if blockOwner(b) == s.handBacks[id].to {
				s.setOwnerLocked(v, b, c.id, "restore")
				if w, _, _ := v.Placement(id); w != nil {
					viewChanged = true
				}
			}
		}
		if viewChanged {
			s.changedLocked(v)
		}
	}
	for _, id := range ids {
		delete(s.handBacks, id)
	}
}

// clientGoneLocked: a client has left for good.
func (s *Server) clientGoneLocked(c *client) {
	for id, h := range s.handBacks {
		if h.client == c.id {
			delete(s.handBacks, id)
		}
	}
	for id := range s.lines {
		s.leaveLineLocked(id, c.id)
	}
}

// ownBlocksLocked is session.own_block.
func (s *Server) ownBlocksLocked(c *client, v *model.Session, a object) (any, error) {
	if !c.attached[v.ID] {
		return nil, &apiError{"conflict", "not attached to session " + v.ID}
	}
	mode := str(a, "mode")
	if mode != "" && mode != "take" && mode != "request" {
		return nil, bad("mode must be take or request")
	}
	take := mode != "request"
	raw, _ := a["block_ids"].([]any)
	if id := str(a, "block_id"); id != "" {
		raw = append(raw, id)
	}
	var ids []string
	for _, r := range raw {
		if r == nil {
			continue
		}
		id, _ := r.(string)
		if v.Blocks[id] == nil {
			return nil, missing("block " + id + " not found")
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		for id := range v.Blocks {
			ids = append(ids, id)
		}
		slices.Sort(ids)
	}
	out := []any{}
	viewChanged := false
	for _, id := range ids {
		b := v.Blocks[id]
		s.claimLocked(id, c.id, take)
		owner := blockOwner(b)
		// request: only a block with no owner (or one whose owner's
		// connection has dropped).
		if owner != c.id && (take || owner == "" || !s.connectedLocked(owner)) {
			s.setOwnerLocked(v, b, c.id, map[bool]string{true: "take", false: "request"}[take])
			delete(s.handBacks, id)
			owner = c.id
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
