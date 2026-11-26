package model

// View renders a session as Rex clients read it (session.view):
//
//	{session_id, label, revision, active_window_id, focused_window,
//	 windows:[{window_id, label, active?, focused_block_id?, zoomed_block_id?,
//	           tiled_zoomed_block_id? (revision 21 on),
//	           layers:[{layer_id, kind, bounds, state?, layout, blocks:[…]}]}]}
//
// A layout node is {rect, block_id, focused?} or {rect, split:{split_id,
// direction, ratio, before, after}}. A layer's blocks are {block_id, label,
// creator_name, flavor, host_id, owner?, rect}; a zoomed block's rect is the
// whole window. A client before revision 21 knows one zoom, the focused
// block's: a tiled zoom behind a focused floating layer is left out for it.
func (s *Session) View(hostID string, rev int) map[string]any {
	windows := []any{}
	var focusedWindow map[string]any
	for _, w := range s.Windows {
		layers := []any{}
		for _, l := range w.Layers {
			var blocks []any
			var node func(n *Node, r Rect) any
			node = func(n *Node, r Rect) any {
				if n == nil {
					return nil
				}
				o := map[string]any{"rect": r}
				if n.Split == nil {
					o["block_id"] = n.BlockID
					if n.BlockID == w.Focused {
						o["focused"] = true
					}
					if b := s.Blocks[n.BlockID]; b != nil {
						br := r
						if b.ID == w.ZoomedBlock() || rev >= 21 && b.ID == w.Zoomed {
							br = Full
						}
						bo := map[string]any{"block_id": b.ID, "label": b.Label, "creator_name": b.Creator,
							"flavor": b.Flavor, "host_id": hostID, "rect": br}
						if b.Owner != "" {
							bo["owner"] = b.Owner
						}
						blocks = append(blocks, bo)
					}
					return o
				}
				a, b := r, r
				if n.Split.Direction == "vertical" {
					a.H *= n.Split.Ratio
					b.Y += a.H
					b.H -= a.H
				} else {
					a.W *= n.Split.Ratio
					b.X += a.W
					b.W -= a.W
				}
				o["split"] = map[string]any{"split_id": n.Split.ID, "direction": n.Split.Direction,
					"ratio": n.Split.Ratio, "before": node(n.Split.Before, a), "after": node(n.Split.After, b)}
				return o
			}
			layout := node(l.Root, l.Bounds)
			if blocks == nil {
				blocks = []any{}
			}
			lo := map[string]any{"layer_id": l.ID, "kind": l.Kind, "bounds": l.Bounds, "layout": layout, "blocks": blocks}
			if l.State != "" {
				lo["state"] = l.State
			}
			layers = append(layers, lo)
		}
		wo := map[string]any{"window_id": w.ID, "label": w.Label, "layers": layers}
		if w.Focused != "" {
			wo["focused_block_id"] = w.Focused
		}
		if z := w.ZoomedBlock(); z != "" {
			wo["zoomed_block_id"] = z
		}
		if rev >= 21 && w.Zoomed != "" {
			wo["tiled_zoomed_block_id"] = w.Zoomed
		}
		if w == s.ActiveWindow() {
			wo["active"] = true
			focusedWindow = wo
		}
		windows = append(windows, wo)
	}
	v := map[string]any{"session_id": s.ID, "label": s.Label, "revision": s.Revision}
	if len(windows) > 0 { // left out for a windowless session, as Rex does
		v["windows"] = windows
	}
	if w := s.ActiveWindow(); w != nil {
		v["active_window_id"] = w.ID
		v["focused_window"] = focusedWindow
	}
	return v
}
