package server

import (
	"fmt"

	"github.com/undefinedopcode/atlantis/pkg/model"
)

// The onboarding block (Rex's API revision 7), as Rex 1.0.2 has it
// (measured against a Rex server): a client draws a walkthrough and the
// block only remembers which step it is on, so another client, or the same
// one after a restart, picks it up there.
//
//   - state: {generation, step}. step is left out while it's empty (the
//     first step).
//   - set_step{step}: moves to step. A move to the step it's on changes
//     nothing; any other bumps the generation and is announced as
//     block_event step_changed {generation, step}.
//   - The flavor's one option, step, is where it starts (generation 0).
//     Other options are ignored.
//   - The step and generation are kept across a restart. The block has no
//     data stream, takes input events and keys without doing anything, and
//     has no actions.

const (
	onboardingCreator = "com.superlogical.onboarding"
	onboardingFlavor  = onboardingCreator + ".onboarding"
)

type onboardingBlock struct {
	step       string
	generation int
}

func onboardingOf(b *model.Block) *onboardingBlock {
	o, _ := b.Impl.(*onboardingBlock)
	return o
}

// newOnboardingBlock is the factory's onboarding block.
func newOnboardingBlock(id string, spec model.BlockSpec) (*model.Block, error) {
	o := &onboardingBlock{}
	if v := spec.Options["step"]; v != nil {
		step, ok := v.(string)
		if !ok {
			return nil, &apiError{"bad_request", fmt.Sprintf(
				"creating %q: decoding flavor options: json: cannot unmarshal %s into Go struct field Options.step of type string",
				onboardingFlavor, jsonKindName(v))}
		}
		o.step = step
	}
	b := &model.Block{ID: id, Label: spec.Label, Flavor: onboardingFlavor, Creator: onboardingCreator, Impl: o}
	if b.Label == "" {
		b.Label = "onboarding"
	}
	return b, nil
}

func (o *onboardingBlock) state() object {
	out := object{"generation": o.generation}
	if o.step != "" {
		out["step"] = o.step
	}
	return out
}

// onboardingMethodLocked runs one of the block's methods. The arguments
// have been checked against the catalogue (help.json).
func (s *Server) onboardingMethodLocked(v *model.Session, b *model.Block, o *onboardingBlock, name string, args object) (any, error) {
	switch name {
	case "state":
		return o.state(), nil
	case "set_step":
		step, _ := args["step"].(string)
		if step != o.step {
			o.step = step
			o.generation++
			s.sessionEventLocked(v.ID, "block_event", object{"block_id": b.ID, "creator_name": onboardingCreator,
				"name": "step_changed", "payload": o.state()})
		}
		return o.state(), nil
	}
	return nil, &apiError{"method_not_found", fmt.Sprintf("method not found: %q", name)}
}

// onboardingCreatorEntry is the block's entry in block_creator.list: Rex's.
func (s *Server) onboardingCreatorEntry() object {
	generation := object{"type": "integer", "description": "Increases with every change to the state.", "minimum": 0}
	stepNow := object{"type": "string", "description": "The step the walkthrough is on. Empty means the first step."}
	result := object{"type": "object", "properties": object{"generation": generation, "step": stepNow},
		"required": []any{"generation"}, "additionalProperties": false}
	return object{
		"name":        onboardingCreator,
		"title":       "Onboarding",
		"description": "A walkthrough that helps set up Rex, shown by the client.",
		"host_id":     s.hostID,
		"flavors": []any{object{
			"name":        "onboarding",
			"flavor":      onboardingFlavor,
			"title":       "Onboarding",
			"description": "Steps for choosing how Rex looks and migrating an existing setup.",
			"options_schema": object{"type": "object", "properties": object{
				"step": object{"type": "string", "description": "The step to start on. Empty starts at the beginning."},
			}, "additionalProperties": false},
		}},
		"api": object{
			"events": object{"step_changed": object{"type": "object", "properties": object{
				"generation": object{"type": "integer", "description": "The state's generation after the change.", "minimum": 0},
				"step":       object{"type": "string", "description": "The new step. Empty means the first step."},
			}, "required": []any{"generation"}, "additionalProperties": false}},
			"methods": object{
				"set_step": object{
					"description": "Move the walkthrough to another step. Emits step_changed when the step changes.",
					"input_schema": object{"type": "object", "properties": object{
						"step": object{"type": "string", "description": "The step to move to. Empty means the first step."},
					}, "required": []any{"step"}, "additionalProperties": false},
					"output_schema": result,
				},
				"state": object{
					"description":   "Return the step the walkthrough is on.",
					"input_schema":  object{"type": "object", "additionalProperties": false},
					"output_schema": result,
				},
			},
		},
	}
}

// onboardingSaved: the step, kept across a restart.
func onboardingSaved(o *onboardingBlock) map[string]any {
	return map[string]any{"onboarding": o.state()}
}

// restoreOnboarding brings a saved walkthrough back where it was.
func restoreOnboarding(b *model.Block, extra map[string]any) {
	o := &onboardingBlock{}
	if st, _ := extra["onboarding"].(map[string]any); st != nil {
		o.step, _ = st["step"].(string)
		if g, ok := st["generation"].(float64); ok && g > 0 {
			o.generation = int(g)
		}
	}
	b.Impl = o
}
