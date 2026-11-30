package model

import "math"

// Rects is where each visible block is in a window, in fractions of it:
// tiled layout first, then floating layers bottom to top. A zoomed floating
// block shows alone, over everything; a tiled zoom shows its block over the
// whole window, under the floating layers; minimized layers show none.
func (w *Window) Rects() (ids []string, rects []Rect) {
	if w.FloatZoomed != "" {
		return []string{w.FloatZoomed}, []Rect{Full}
	}
	var walk func(n *Node, r Rect)
	walk = func(n *Node, r Rect) {
		if n == nil {
			return
		}
		if n.Split == nil {
			ids = append(ids, n.BlockID)
			rects = append(rects, r)
			return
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
		walk(n.Split.Before, a)
		walk(n.Split.After, b)
	}
	for _, l := range w.Layers {
		if l.State == "minimized" {
			continue
		}
		if l.Kind == "tiled" && w.Zoomed != "" {
			ids, rects = append(ids, w.Zoomed), append(rects, Full)
			continue
		}
		walk(l.Root, l.Bounds)
	}
	return ids, rects
}

// FocusDirection moves a window's focus to the nearest visible block on one
// side (left, right, up, down) of the focused one: of the blocks beyond that
// edge that overlap it across, the closest, then the most overlapping, then
// the one nearest the focused block's centre. No wrapping. A zoomed window
// stays as it is.
func (s *Session) FocusDirection(windowID, direction string) (bool, error) {
	w, err := s.navWindow(windowID)
	if err != nil {
		return false, err
	}
	switch direction {
	case "left", "right", "up", "down":
	default:
		return false, badRequest("direction must be left, right, up or down")
	}
	ids, rects := w.Rects()
	cur := -1
	for i, id := range ids {
		if id == w.Focused {
			cur = i
		}
	}
	if cur < 0 || len(ids) < 2 {
		return false, nil
	}
	c := rects[cur]
	const eps = 1e-6
	best := -1
	var bestDist, bestOverlap, bestCentre float64
	for i, r := range rects {
		if i == cur {
			continue
		}
		var dist, overlap, centre float64
		switch direction {
		case "left":
			dist = c.X - r.Right()
			overlap = math.Min(c.Bottom(), r.Bottom()) - math.Max(c.Y, r.Y)
			centre = math.Abs((r.Y + r.H/2) - (c.Y + c.H/2))
		case "right":
			dist = r.X - c.Right()
			overlap = math.Min(c.Bottom(), r.Bottom()) - math.Max(c.Y, r.Y)
			centre = math.Abs((r.Y + r.H/2) - (c.Y + c.H/2))
		case "up":
			dist = c.Y - r.Bottom()
			overlap = math.Min(c.Right(), r.Right()) - math.Max(c.X, r.X)
			centre = math.Abs((r.X + r.W/2) - (c.X + c.W/2))
		case "down":
			dist = r.Y - c.Bottom()
			overlap = math.Min(c.Right(), r.Right()) - math.Max(c.X, r.X)
			centre = math.Abs((r.X + r.W/2) - (c.X + c.W/2))
		}
		if dist < -eps || overlap <= eps {
			continue // not beyond that edge, or not alongside
		}
		dist = math.Max(0, dist)
		better := best < 0 || dist < bestDist-eps ||
			(math.Abs(dist-bestDist) <= eps && (overlap > bestOverlap+eps ||
				(math.Abs(overlap-bestOverlap) <= eps && centre < bestCentre)))
		if better {
			best, bestDist, bestOverlap, bestCentre = i, dist, overlap, centre
		}
	}
	if best < 0 {
		return false, nil
	}
	return s.focus(w, ids[best]), nil
}

// FocusPane moves a window's focus to the next (+1) or previous (-1) visible
// block in layout order, wrapping round if asked.
func (s *Session) FocusPane(windowID string, step int, wrap bool) (bool, error) {
	w, err := s.navWindow(windowID)
	if err != nil {
		return false, err
	}
	ids, _ := w.Rects()
	if len(ids) < 2 {
		return false, nil
	}
	i := 0
	for j, id := range ids {
		if id == w.Focused {
			i = j
		}
	}
	to := i + step
	if to < 0 || to >= len(ids) {
		if !wrap {
			return false, nil
		}
		to = (to%len(ids) + len(ids)) % len(ids)
	}
	return s.focus(w, ids[to]), nil
}

// FocusWindowStep makes the next (+1) or previous (-1) window active,
// wrapping round if asked.
func (s *Session) FocusWindowStep(step int, wrap bool) (bool, error) {
	if len(s.Windows) < 2 {
		return false, nil
	}
	i := 0
	for j, w := range s.Windows {
		if w == s.ActiveWindow() {
			i = j
		}
	}
	to := i + step
	if to < 0 || to >= len(s.Windows) {
		if !wrap {
			return false, nil
		}
		to = (to%len(s.Windows) + len(s.Windows)) % len(s.Windows)
	}
	s.Active = s.Windows[to].ID
	return true, nil
}

func (s *Session) navWindow(windowID string) (*Window, error) {
	if windowID != "" {
		if w := s.Window(windowID); w != nil {
			return w, nil
		}
		return nil, notFound("window not found")
	}
	if w := s.ActiveWindow(); w != nil {
		return w, nil
	}
	return nil, notFound("session has no windows")
}
