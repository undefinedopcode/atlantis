package server

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/internal/sessname"
	"github.com/undefinedopcode/atlantis/pkg/config"
	"github.com/undefinedopcode/atlantis/pkg/model"
)

const (
	maxSessions = 64
	maxWindows  = 64
	maxPanes    = 64
)

func str(o object, k string) string { v, _ := o[k].(string); return v }

func boolArg(o object, k string, def bool) bool {
	if v, ok := o[k].(bool); ok {
		return v
	}
	return def
}

func (s *Server) dispatch(c *client, method string, a object) (any, error) {
	if idempotentMethods[method] {
		return s.idempotentLocked(c, method, a, func() (any, error) { return s.dispatchMethod(c, method, a) })
	}
	return s.dispatchMethod(c, method, a)
}

func (s *Server) dispatchMethod(c *client, method string, a object) (any, error) {
	switch method {
	case "server.version":
		return s.version(), nil
	case "server.status":
		return s.status(), nil
	case "server.tailscale.enable", "server.tailscale.disable", "server.tailscale.login",
		"server.tailscale.logout", "server.tailscale.rename", "server.tailscale.status":
		return s.tailscaleRequest(c, method, a)
	case "server.pairing.open", "server.pairing.confirm", "server.pairing.reject",
		"server.pairing.close", "server.pairing.remove":
		return s.pairingRequest(c, method, a)
	case "server.stop":
		return s.stopLocked(c, a)
	case "help.all":
		return help(), nil
	case "server.whoami":
		return object{"principal": principalView(c), "client_id": c.id}, nil
	case "session.list":
		return object{"sessions": s.listedLocked()}, nil
	case "session.attach_all":
		c.listening = true
		c.all = str(a, "event_scope") == "all"
		return object{"sessions": s.listedLocked()}, nil
	case "session.bootstrap":
		return s.bootstrapLocked(c, a), nil
	case "session.create":
		return s.createLocked(a)
	case "session.move":
		return s.moveSessionLocked(a)
	case "client.set_label":
		label, ok := a["label"].(string)
		if !ok {
			return nil, bad("label must be a string")
		}
		if label = strings.TrimSpace(label); label == "" {
			delete(c.info, "label")
		} else {
			c.info["label"] = label
		}
		s.clientEventLocked("client_changed", object{"client": s.clientEntryLocked(c)})
		return object{}, nil
	case "client.list":
		return object{"clients": s.clientListLocked()}, nil
	case "client.undo_close":
		return s.undoCloseLocked(c, a)
	case "focus_history.reverse":
		return s.reverseFocusLocked(c, a)
	case "client.inspect":
		return s.inspectClientLocked(a)
	case "target.resolve", "target.complete":
		return s.targetRequestLocked(method, a)
	case "client.keymap":
		return s.keymapLocked(c, a)
	case "client.reply":
		return s.replyLocked(c, a)
	case "client.action", "client.perform", "server.config_reload":
		return nil, &apiError{"internal", method + " can't run here"} // served apart: see asyncMethods
	case "hosts.list":
		return object{"hosts": s.hostListLocked(), "hash": s.hostsHashLocked()}, nil
	case "hosts.put":
		return s.hostsPutLocked(a)
	case "hosts.remove":
		return s.hostsRemoveLocked(a)
	case "block_creator.list":
		return object{"creators": s.creatorEntries()}, nil
	}

	// The rest are about a session (and perhaps a block in it).
	if !strings.HasPrefix(method, "session.") && !strings.HasPrefix(method, "block.") &&
		creatorOfMethod(method) == "" && method != "data.connect" && method != "client.key" {
		return nil, &apiError{"method_not_found", "method not implemented: " + method}
	}
	v := s.session(str(a, "session_id"))
	if v == nil {
		return nil, &apiError{"session_not_found", "session not found"}
	}
	if method == "session.attach" {
		s.attachLocked(c, v)
		return object{"client_id": c.id, "view": v.View(s.hostID, c.revision)}, nil
	}
	if !c.attached[v.ID] {
		if method == "session.disown_block" {
			return nil, bad("session.disown_block needs the session attached with session.attach or session.bootstrap")
		}
		return nil, &apiError{"conflict", "not attached to session " + v.ID}
	}
	switch method {
	case "session.detach":
		s.passOnLocked(c, v, false, "disconnect")
		delete(c.attached, v.ID)
		s.clientDisconnectedLocked(c, v.ID)
		// Its closes there that it could have undone are freed.
		s.freeHoldsLocked(func(h *held) bool { return h.client == c.id && h.v == v && h.kind != heldSession })
		return object{}, nil
	case "session.view":
		return v.View(s.hostID, c.revision), nil
	case "session.help":
		return help(), nil
	case "session.destroy":
		s.destroySessionLocked(c, v, boolArg(a, "undoable", false))
		return object{}, nil
	case "session.disown_block":
		return s.disownLocked(c, v, a)
	case "session.transfer_window":
		return s.transferWindowLocked(c, v, a)
	case "session.set_label":
		label := strings.TrimSpace(str(a, "label"))
		if label == "" {
			return nil, bad("label must not be empty")
		}
		if v.Label != label {
			v.Label = label
			s.sessionEventLocked(v.ID, "session_label_changed", object{"label": label})
			return s.changedLocked(v), nil
		}
		return object{"revision": v.Revision}, nil
	case "session.list_blocks":
		blocks := []any{}
		for _, id := range s.blockOrder(v) {
			blocks = append(blocks, s.describeLocked(v, v.Blocks[id]))
		}
		return object{"blocks": blocks}, nil
	case "session.list_clients":
		return object{"clients": s.clientListLocked()}, nil

	case "session.new_window":
		if len(v.Windows) >= maxWindows {
			return nil, bad("window limit reached")
		}
		if a["layout"] == nil {
			return nil, bad("layout is required")
		}
		label := str(a, "window_label")
		if label == "" {
			label = str(a, "label")
		}
		w, ids, err := v.NewWindow(a["layout"], label, boolArg(a, "focus", true), s.factory)
		if err != nil {
			s.discardLocked(v, ids)
			return nil, err
		}
		if len(ids) > maxPanes {
			s.discardLocked(v, ids)
			v.Windows = v.Windows[:len(v.Windows)-1]
			return nil, bad("window pane limit reached")
		}
		s.ownNewLocked(c, v, ids)
		r := s.changedLocked(v)
		r["window_id"], r["block_ids"] = w.ID, ids
		return r, nil
	case "session.close_window":
		return s.closeWindowLocked(c, v, str(a, "window_id"), boolArg(a, "undoable", false))
	case "session.new_block":
		// A detached block, in no window until session.move_block places it;
		// the view, and so its revision, doesn't change.
		flavor := str(a, "flavor")
		if flavor == "" {
			return nil, bad("flavor is required")
		}
		spec := object{"flavor": flavor}
		for _, k := range []string{"options", "label"} {
			if x, ok := a[k]; ok {
				spec[k] = x
			}
		}
		_, ids, err := v.BuildLayout(object{"block": spec}, s.factory)
		if err != nil || len(ids) != 1 {
			s.discardLocked(v, ids)
			if err == nil {
				err = bad("could not create the block")
			}
			return nil, err
		}
		s.ownNewLocked(c, v, ids)
		s.shapeEventsLocked(v) // block_created, with no view change
		return object{"block_id": ids[0], "revision": v.Revision}, nil
	case "session.new_split":
		window := str(a, "window_id")
		anchor := str(a, "anchor_block_id")
		if anchor == "" {
			anchor = str(a, "anchor_id")
		}
		if w := v.Window(window); w != nil && len(w.Blocks()) >= maxPanes {
			return nil, bad("window pane limit reached")
		}
		ratio, _ := a["ratio"].(float64)
		layout := a["layout"]
		if layout == nil {
			layout = object{"block": object{"flavor": shellFlavor}}
		}
		ids, anchorID, splitID, err := v.NewSplit(window, anchor, str(a, "direction"), str(a, "side"), ratio, layout,
			boolArg(a, "focus", false), s.factory)
		if err != nil {
			s.discardLocked(v, ids)
			return nil, err
		}
		s.ownNewLocked(c, v, ids)
		r := s.changedLocked(v)
		// anchor_id since API revision 1 (anchor_block_id before).
		r["block_ids"], r["anchor_id"], r["split_ids"] = ids, anchorID, []string{splitID}
		return r, nil
	case "session.new_layer":
		bounds, err := parseBounds(a["bounds"])
		if err != nil {
			return nil, err
		}
		layout := a["layout"]
		if layout == nil {
			layout = object{"block": object{"flavor": shellFlavor}}
		}
		l, ids, err := v.NewLayer(str(a, "window_id"), bounds, layout, boolArg(a, "focus", true), s.factory)
		if err != nil {
			s.discardLocked(v, ids)
			return nil, err
		}
		s.ownNewLocked(c, v, ids)
		r := s.changedLocked(v)
		r["layer_id"], r["block_ids"] = l.ID, ids
		return r, nil
	case "session.float_block":
		bounds := model.Rect{X: 0.15, Y: 0.12, W: 0.7, H: 0.72}
		if a["bounds"] != nil {
			var err error
			if bounds, err = parseBounds(a["bounds"]); err != nil {
				return nil, err
			}
		}
		l, err := v.FloatBlock(str(a, "block_id"), bounds)
		if err != nil {
			return nil, err
		}
		r := s.changedLocked(v)
		r["layer_id"] = l.ID
		return r, nil
	case "session.detach_block":
		return s.mutate(v)(v.DetachBlock(str(a, "block_id")))
	case "session.close_layer":
		ids, err := v.CloseLayer(str(a, "layer_id"))
		if err != nil {
			return nil, err
		}
		s.closeBlocksLocked(v, ids)
		s.blocksClosedLocked(v.ID, ids) // before the view change, as Rex does here
		s.afterRemovalLocked(v)
		return object{"revision": v.Revision}, nil
	case "session.raise_layer", "session.lower_layer":
		rel := str(a, "above_layer_id")
		if method == "session.lower_layer" {
			rel = str(a, "below_layer_id")
		}
		if rel == "" {
			rel = str(a, "relative_layer_id")
		}
		return s.mutate(v)(v.MoveLayer(str(a, "layer_id"), rel, method == "session.raise_layer"))
	case "session.resize_layer":
		bounds, err := parseBounds(a["bounds"])
		if err != nil {
			return nil, err
		}
		return s.mutate(v)(v.ResizeLayer(str(a, "layer_id"), bounds))
	case "session.set_layer_state":
		return s.mutate(v)(v.SetLayerState(str(a, "layer_id"), str(a, "state"), boolArg(a, "focus", false)))
	case "session.resize_pane":
		ratio, ok := a["ratio"].(float64)
		if !ok {
			return nil, bad("ratio is required")
		}
		return s.mutate(v)(v.ResizePane(str(a, "before_block_id"), str(a, "after_block_id"), str(a, "direction"), ratio))
	case "session.swap_blocks":
		return s.mutate(v)(v.SwapBlocks(str(a, "block_id"), str(a, "other_block_id")))
	case "session.move_block":
		ratio, _ := a["ratio"].(float64)
		anchor := str(a, "anchor_block_id")
		target := str(a, "window_id")
		if anchor == "" && target != "" {
			// Into another window: beside its focused block.
			if w := v.Window(target); w != nil {
				anchor = w.Focused
			} else {
				return nil, missing("window not found")
			}
		}
		splitID, err := v.MoveBlock(str(a, "block_id"), anchor, str(a, "direction"), str(a, "side"), ratio)
		if err != nil {
			return nil, err
		}
		r := s.changedLocked(v)
		r["created_split_id"] = splitID
		return r, nil
	case "session.zoom_block":
		var zoom *bool
		if z, ok := a["zoom"].(bool); ok {
			zoom = &z
		}
		id, zoomed, changed, err := v.ZoomBlock(str(a, "window_id"), str(a, "block_id"), zoom)
		if err != nil {
			return nil, err
		}
		r := object{"revision": v.Revision}
		if changed {
			r = s.changedLocked(v)
		}
		r["block_id"], r["zoomed"] = id, zoomed
		return r, nil
	case "session.move_window":
		return s.mutate(v)(v.MoveWindow(str(a, "window_id"), str(a, "before_window_id")))
	case "session.focus_window":
		return s.mutate(v)(v.FocusWindow(str(a, "window_id")))
	case "session.set_window_label":
		return s.mutate(v)(v.SetWindowLabel(str(a, "window_id"), str(a, "label")))
	case "session.focus_block":
		return s.mutate(v)(v.FocusBlock(str(a, "block_id")))
	case "session.focus_direction":
		return s.mutate(v)(v.FocusDirection(str(a, "window_id"), str(a, "direction")))
	case "session.focus_next_pane", "session.focus_previous_pane":
		return s.mutate(v)(v.FocusPane(str(a, "window_id"), step(method), boolArg(a, "wrap", true)))
	case "session.focus_next_window", "session.focus_previous_window":
		return s.mutate(v)(v.FocusWindowStep(step(method), boolArg(a, "wrap", true)))
	case "session.set_block_label":
		return s.mutate(v)(v.SetBlockLabel(str(a, "block_id"), str(a, "label")))
	case "session.own_block":
		return s.ownBlocksLocked(c, v, a)
	case "data.connect":
		return s.issueTicketLocked(c, v, a)
	}

	// Block methods.
	switch {
	case method == "session.describe_block", method == "block.close", method == "client.key",
		method == "block.event", method == "block.method", creatorOfMethod(method) != "":
	default:
		return nil, &apiError{"method_not_found", "method not implemented: " + method}
	}
	b := v.Blocks[str(a, "block_id")]
	if b == nil {
		return nil, missing("block not found")
	}
	switch method {
	case "session.describe_block":
		out := object{"block": s.describeLocked(v, b)}
		for _, e := range s.creatorEntries() {
			if e["name"] == b.Creator && e["api"] != nil {
				out["api"] = e["api"]
			}
		}
		return out, nil
	case "block.close":
		return s.closeBlockLocked(c, v, b, boolArg(a, "undoable", false)), nil
	case "client.key":
		t := termOf(b)
		if t == nil && onboardingOf(b) != nil {
			return object{"handled": false}, nil // as Rex: taken, and nothing done
		}
		if t == nil {
			return nil, bad("block takes no keys")
		}
		k, _ := a["key"].(map[string]any)
		if k == nil {
			return nil, bad("key is required")
		}
		if p, ok := a["prefix"]; ok && p != nil {
			if _, err := config.CanonicalKeys(p); err != nil {
				return nil, bad("prefix: " + err.Error())
			}
		}
		return object{"handled": false}, t.Key(k)
	case "block.event":
		t := termOf(b)
		if t == nil && onboardingOf(b) != nil {
			return object{}, nil
		}
		if t == nil {
			return nil, bad("block takes no input")
		}
		ev, _ := a["event"].(map[string]any)
		if ev == nil {
			return nil, bad("event is required")
		}
		return object{}, t.Event(ev)
	case "block.method":
		args, _ := a["args"].(map[string]any)
		if args == nil {
			args = object{}
		}
		return s.blockMethodLocked(c, v, b, str(a, "method"), args)
	}
	if creator := creatorOfMethod(method); creator != b.Creator {
		return nil, &apiError{"conflict", fmt.Sprintf("%s is for %s blocks, but block %s is a %s block",
			method, creator, b.ID, b.Creator)}
	}
	if name, ok := strings.CutPrefix(method, b.Creator+"."); ok {
		args, _ := a["args"].(map[string]any)
		if args == nil {
			args = object{}
		}
		return s.blockMethodLocked(c, v, b, name, args)
	}
	return nil, &apiError{"method_not_found", "method not implemented: " + method}
}

// blockMethodLocked runs a method of the block's creator.
func (s *Server) blockMethodLocked(c *client, v *model.Session, b *model.Block, name string, args object) (any, error) {
	if fsOf(b) != nil {
		return s.fsMethod(c, v, b, name, args)
	}
	if t := tunnelOf(b); t != nil {
		return s.tunnelMethod(t, name)
	}
	if o := onboardingOf(b); o != nil {
		return s.onboardingMethodLocked(v, b, o, name, args)
	}
	return s.terminalMethod(c, v, b, name, args)
}

// creatorEntries: block_creator.list's creators, by name as Rex lists them.
func (s *Server) creatorEntries() []object {
	var creators []object
	if !s.opts.NoFS {
		creators = append(creators, s.fsCreatorEntry())
	}
	creators = append(creators, s.onboardingCreatorEntry())
	creators = append(creators, object{"name": terminalCreator, "title": "Terminal", "host_id": s.hostID,
		"description": "A terminal that runs a shell or any other command-line program.",
		"api":         terminalAPI(),
		"flavors": []any{object{"name": "shell", "flavor": shellFlavor, "title": "Shell",
			"description": "A terminal that runs the user's shell, or a command you choose."}}})
	return append(creators, s.tunnelCreatorEntry())
}

// creatorOfMethod: the block creator a method is named for
// ("com.superlogical.terminal.title": the terminal), else "".
func creatorOfMethod(method string) string {
	for _, c := range []string{terminalCreator, fsCreator, tunnelCreator, onboardingCreator} {
		if strings.HasPrefix(method, c+".") {
			return c
		}
	}
	return ""
}

func step(method string) int {
	if strings.Contains(method, "previous") {
		return -1
	}
	return 1
}

// mutate turns a model operation's (changed, error) into a reply: the
// revision, bumped and announced if anything changed.
func (s *Server) mutate(v *model.Session) func(bool, error) (any, error) {
	return func(changed bool, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		if !changed {
			return object{"revision": v.Revision}, nil
		}
		return s.changedLocked(v), nil
	}
}

// changedLocked bumps a session's revision, tells attached clients, and
// tells terminals whose focus changed.
func (s *Server) changedLocked(v *model.Session) object {
	v.FixZooms()
	s.shapeEventsLocked(v)
	v.Revision++
	s.sessionEventLocked(v.ID, "session_view_changed", object{"revision": v.Revision})
	focused := ""
	if w := v.ActiveWindow(); w != nil {
		focused = w.Focused
	}
	if last := s.lastFocus[v.ID]; last != focused {
		if b := v.Blocks[last]; b != nil {
			if t := termOf(b); t != nil {
				t.Focus(false)
			}
		}
		if b := v.Blocks[focused]; b != nil {
			if t := termOf(b); t != nil {
				t.Focus(true)
			}
		}
		s.lastFocus[v.ID] = focused
	}
	return object{"revision": v.Revision}
}

// discardLocked ends blocks made for a layout that then failed.
func (s *Server) discardLocked(v *model.Session, ids []string) {
	for _, id := range ids {
		if b := v.Blocks[id]; b != nil {
			closeImpl(b)
		}
		v.RemoveBlock(id)
	}
}

func (s *Server) session(id string) *model.Session {
	for _, v := range s.sessions {
		if v.ID == id {
			return v
		}
	}
	return nil
}

func (s *Server) listedLocked() []any {
	out := []any{}
	for _, v := range s.sessions {
		out = append(out, object{"session_id": v.ID, "label": v.Label})
	}
	return out
}

func (s *Server) attachLocked(c *client, v *model.Session) {
	if !c.attached[v.ID] {
		c.attached[v.ID] = true
		s.clientConnectedLocked(c, v)
	}
}

func (s *Server) createLocked(a object) (any, error) {
	if len(s.sessions) >= maxSessions {
		return nil, bad("session limit reached")
	}
	label := strings.TrimSpace(str(a, "label"))
	if label == "" {
		// As Rex names one (an adjective and a landform, "tidal-dune"), but
		// an animal: "brisk-otter", one no live session has.
		label = s.freshLabelLocked()
	}
	v := &model.Session{ID: model.NewID("session"), Label: label, Blocks: map[string]*model.Block{}}
	specs, _ := a["initial_windows"].([]any)
	if len(specs) == 0 {
		specs = []any{object{"layout": object{"block": object{"flavor": shellFlavor}}}}
	}
	if len(specs) > maxWindows {
		return nil, bad("window limit reached")
	}
	initial := []any{}
	for _, raw := range specs {
		spec, _ := raw.(map[string]any)
		if spec == nil || spec["layout"] == nil {
			s.discardAll(v)
			return nil, bad("each initial window needs a layout")
		}
		label := str(spec, "window_label")
		if label == "" {
			label = str(spec, "label")
		}
		// As in Rex, the last initial window is the active one.
		w, ids, err := v.NewWindow(spec["layout"], label, true, s.factory)
		if err == nil && len(ids) > maxPanes {
			err = bad("window pane limit reached")
		}
		if err != nil {
			s.discardAll(v)
			return nil, err
		}
		initial = append(initial, object{"window_id": w.ID, "block_ids": ids, "revision": v.Revision})
	}
	s.sessions = append(s.sessions, v)
	s.noteShapeLocked(v)
	listed := object{"session_id": v.ID, "label": v.Label}
	s.emitLocked("session_created", object{"session": listed})
	return object{"session_id": v.ID, "session": listed, "initial_windows": initial}, nil
}

// freshLabelLocked is a name for a new session that no session has.
func (s *Server) freshLabelLocked() string {
	label, err := sessname.Unique(func(name string) bool {
		return slices.ContainsFunc(s.sessions, func(v *model.Session) bool { return v.Label == name })
	})
	if err != nil {
		return sessname.Name()
	}
	return label
}

func (s *Server) discardAll(v *model.Session) {
	for _, b := range v.Blocks {
		closeImpl(b)
	}
}

// destroyLocked ends a session, told as Rex tells it: client_disconnected
// for each client attached, the view change for its windows going, if it
// had any, block_closed for each block, then session_destroyed, the last
// event about it.
func (s *Server) destroyLocked(v *model.Session) {
	if slices.Index(s.sessions, v) < 0 {
		return
	}
	s.disconnectAllLocked(v)
	// What was held in it goes with it.
	s.freeHoldsLocked(func(h *held) bool { return h.v == v })
	ids := s.blockOrder(v)
	for _, b := range v.Blocks {
		closeImpl(b)
	}
	if len(v.Windows) > 0 {
		v.Revision++
		s.sessionEventLocked(v.ID, "session_view_changed", object{"revision": v.Revision})
	}
	s.blocksClosedLocked(v.ID, ids)
	s.unlistLocked(v)
}

// disconnectAllLocked: client_disconnected for every client attached to a
// session that is going (they stay attached until it is unlisted, to hear
// the rest).
func (s *Server) disconnectAllLocked(v *model.Session) {
	var attached []*client
	for _, c := range s.clients {
		if c.attached[v.ID] {
			attached = append(attached, c)
		}
	}
	slices.SortFunc(attached, func(a, b *client) int { return a.connectedAt.Compare(b.connectedAt) })
	for _, c := range attached {
		s.clientDisconnectedLocked(c, v.ID)
	}
}

// unlistLocked takes a session out of the list, as destroyed to every
// client: they are detached, and session_destroyed goes out.
func (s *Server) unlistLocked(v *model.Session) {
	i := slices.Index(s.sessions, v)
	if i < 0 {
		return
	}
	s.sessions = slices.Delete(s.sessions, i, i+1)
	s.emitLocked("session_destroyed", object{"session_id": v.ID})
	// Attached clients that aren't listening still hear it.
	for _, c := range s.clients {
		if c.attached[v.ID] {
			if c.conn != nil && !c.listening {
				s.sendLocked(c, "session_destroyed", object{"session_id": v.ID})
			}
			delete(c.attached, v.ID)
		}
	}
	delete(s.lastFocus, v.ID)
	delete(s.shapes, v.ID)
}

func (s *Server) moveSessionLocked(a object) (any, error) {
	v := s.session(str(a, "session_id"))
	if v == nil {
		return nil, &apiError{"session_not_found", "session not found"}
	}
	before := str(a, "before_session_id")
	var b *model.Session
	if before != "" {
		if b = s.session(before); b == nil {
			return nil, &apiError{"session_not_found", "session " + before + " not found"}
		}
	}
	if b == v {
		return object{}, nil
	}
	old := slices.Clone(s.sessions)
	i := slices.Index(s.sessions, v)
	s.sessions = slices.Delete(s.sessions, i, i+1)
	to := len(s.sessions)
	if b != nil {
		to = slices.Index(s.sessions, b)
	}
	s.sessions = slices.Insert(s.sessions, to, v)
	if !slices.Equal(old, s.sessions) {
		s.emitLocked("session_moved", object{"session_id": v.ID})
	}
	return object{}, nil
}

func (s *Server) bootstrapLocked(c *client, a object) object {
	c.listening = true
	c.all = str(a, "event_scope") == "all"
	out := object{"client_id": c.id, "server_status": s.status(), "attach_all": object{"sessions": s.listedLocked()},
		"selected_session": nil}
	var attached []*model.Session
	// attach_session_ids set, even to an empty list, attaches just those
	// (Rex's app sends [] to attach none) and selected_session stays null.
	if ids, ok := a["attach_session_ids"].([]any); ok {
		list := []any{}
		for _, raw := range ids {
			id, _ := raw.(string)
			if v := s.session(id); v != nil && !slices.Contains(attached, v) {
				s.attachLocked(c, v)
				attached = append(attached, v)
				list = append(list, object{"session": object{"session_id": v.ID, "label": v.Label}, "view": v.View(s.hostID, c.revision)})
			}
		}
		out["attached_sessions"] = list
	} else {
		var v *model.Session
		if pref := str(a, "preferred_session_id"); pref != "" {
			v = s.session(pref)
		}
		if v == nil && len(s.sessions) > 0 {
			v = s.sessions[0]
		}
		if v != nil {
			s.attachLocked(c, v)
			attached = append(attached, v)
			view := v.View(s.hostID, c.revision)
			out["selected_session"] = object{"session": object{"session_id": v.ID, "label": v.Label},
				"attachment": object{"client_id": c.id, "view": view}, "view": view}
		}
	}
	// Tickets for each terminal block in the sessions attached, if asked.
	if reqs, ok := a["data_tickets"].([]any); ok && len(reqs) > 0 {
		wantTerminal := false
		for _, raw := range reqs {
			r, _ := raw.(map[string]any)
			if str(r, "data_ref_id") == "terminal" && (str(r, "subprotocol") == "" || str(r, "subprotocol") == terminalProtocol) &&
				(str(r, "creator_name") == "" || str(r, "creator_name") == terminalCreator) {
				wantTerminal = true
			}
		}
		tickets := []any{}
		if wantTerminal {
			for _, v := range attached {
				for _, id := range s.blockOrder(v) {
					if termOf(v.Blocks[id]) != nil && len(s.tickets) < maxTickets {
						tickets = append(tickets, s.newTicketLocked(c, v, v.Blocks[id]))
					}
				}
			}
		}
		out["data_tickets"] = tickets
	}
	return out
}

// blockOrder is a session's blocks in window and layout order, then any
// detached ones.
func (s *Server) blockOrder(v *model.Session) []string {
	var out []string
	for _, w := range v.Windows {
		out = append(out, w.Blocks()...)
	}
	var rest []string
	for id := range v.Blocks {
		if !slices.Contains(out, id) {
			rest = append(rest, id)
		}
	}
	slices.Sort(rest)
	return append(out, rest...)
}

func (s *Server) describeLocked(v *model.Session, b *model.Block) object {
	o := object{"block_id": b.ID, "label": b.Label, "creator_name": b.Creator, "flavor": b.Flavor, "host_id": s.hostID,
		"placement": "detached"}
	if w, _, _ := v.Placement(b.ID); w != nil {
		o["placement"], o["window_id"] = "placed", w.ID
	}
	if b.Owner != "" {
		o["owner"] = b.Owner
	}
	return o
}

func (s *Server) clientListLocked() []any {
	out := []any{}
	for _, c := range s.clients {
		out = append(out, s.clientEntryLocked(c))
	}
	return out
}

// clientEntryLocked: a client as client.list and the client events show it.
func (s *Server) clientEntryLocked(c *client) object {
	{
		state := "connected"
		if c.conn == nil {
			state = "lost"
		}
		ids := []string{}
		for id := range c.attached {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		o := object{"client_id": c.id, "info": c.info, "connection_state": state, "session_ids": ids,
			"principal": principalView(c), "connected_at": c.connectedAt.UTC().Format(time.RFC3339Nano)}
		if c.conn == nil {
			o["connection_lost_at"] = c.lostAt.UTC().Format(time.RFC3339Nano)
		}
		if c.actionList != nil {
			o["actions"] = c.actionList
		}
		return o
	}
}

// clientEventLocked tells clients listening to everything (event_scope
// "all") that a client joined, changed or left, command lines too, as Rex
// does; or that one performed an action (client_performed).
func (s *Server) clientEventLocked(kind string, payload object) {
	for _, o := range s.clients {
		if o.conn != nil && o.listening && o.all {
			s.sendLocked(o, kind, payload)
		}
	}
}

// parseBounds reads {x,y,w,h} or [x,y,w,h] (rexia's spelling).
func parseBounds(v any) (model.Rect, error) {
	if arr, ok := v.([]any); ok {
		if len(arr) != 4 {
			return model.Rect{}, bad("bounds must be [x,y,w,h]")
		}
		v = object{"x": arr[0], "y": arr[1], "w": arr[2], "h": arr[3]}
	}
	return model.ParseBounds(v)
}
