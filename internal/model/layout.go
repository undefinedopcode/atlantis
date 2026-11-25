package model

import (
	"fmt"
	"math"
)

// BlockSpec is a leaf of a layout as a client sends it:
// {"block":{"flavor":…, "options":{…}, "label":…}}.
type BlockSpec struct {
	Flavor  string
	Label   string
	Options map[string]any
}

// Factory makes a block for a spec (starting whatever runs it). The server
// supplies it; the model calls it once per leaf.
type Factory func(sessionID string, spec BlockSpec) (*Block, error)

// Error is a request failure with a Rex error code: not_found, bad_request,
// conflict, internal.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func notFound(f string, a ...any) error   { return &Error{"not_found", fmt.Sprintf(f, a...)} }
func badRequest(f string, a ...any) error { return &Error{"bad_request", fmt.Sprintf(f, a...)} }

// BuildLayout makes blocks for a layout spec and returns its tree and the new
// block ids, in order. On error, blocks already made are returned to be
// closed by the caller.
func (s *Session) BuildLayout(spec any, make Factory) (*Node, []string, error) {
	var ids []string
	var build func(v any, depth int) (*Node, error)
	build = func(v any, depth int) (*Node, error) {
		if depth > 32 {
			return nil, badRequest("layout is too deep")
		}
		o, ok := v.(map[string]any)
		if !ok {
			return nil, badRequest("a layout node must be an object")
		}
		if b, ok := o["block"].(map[string]any); ok {
			bs := BlockSpec{Options: map[string]any{}}
			bs.Flavor, _ = b["flavor"].(string)
			bs.Label, _ = b["label"].(string)
			if opts, ok := b["options"].(map[string]any); ok {
				bs.Options = opts
			}
			if bs.Flavor == "" {
				bs.Flavor = "com.superlogical.terminal.shell"
			}
			blk, err := make(s.ID, bs)
			if err != nil {
				return nil, err
			}
			if blk.ID == "" {
				blk.ID = NewID("block")
			}
			s.Blocks[blk.ID] = blk
			ids = append(ids, blk.ID)
			return &Node{BlockID: blk.ID}, nil
		}
		if sp, ok := o["split"].(map[string]any); ok {
			dir, _ := sp["direction"].(string)
			if dir == "" {
				dir = "horizontal"
			}
			if dir != "horizontal" && dir != "vertical" {
				return nil, badRequest("invalid split direction %q", dir)
			}
			ratio := 0.5
			if r, ok := sp["ratio"].(float64); ok {
				ratio = r
			}
			if !validRatio(ratio) {
				return nil, badRequest("ratio must be between zero and one")
			}
			before, err := build(sp["before"], depth+1)
			if err != nil {
				return nil, err
			}
			after, err := build(sp["after"], depth+1)
			if err != nil {
				return nil, err
			}
			return &Node{Split: &Split{ID: NewID("split"), Direction: dir, Ratio: ratio, Before: before, After: after}}, nil
		}
		return nil, badRequest("a layout node needs a block or a split")
	}
	root, err := build(spec, 0)
	return root, ids, err
}

func validRatio(r float64) bool {
	return r > 0 && r < 1 && !math.IsNaN(r) && !math.IsInf(r, 0)
}

// ParseBounds reads {x,y,w,h}: finite, positive size, inside the unit square.
func ParseBounds(v any) (Rect, error) {
	o, ok := v.(map[string]any)
	if !ok {
		return Rect{}, badRequest("bounds must be an object {x,y,w,h}")
	}
	var r Rect
	for k, dst := range map[string]*float64{"x": &r.X, "y": &r.Y, "w": &r.W, "h": &r.H} {
		n, ok := o[k].(float64)
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) {
			return Rect{}, badRequest("bounds.%s must be a finite number", k)
		}
		*dst = n
	}
	const eps = 1e-9
	if r.X < 0 || r.Y < 0 || r.W <= 0 || r.H <= 0 || r.X+r.W > 1+eps || r.Y+r.H > 1+eps {
		return Rect{}, badRequest("bounds must be a normalized rectangle inside the unit square")
	}
	return r, nil
}
