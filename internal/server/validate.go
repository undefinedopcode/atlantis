package server

import (
	"fmt"
	"maps"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Checking requests against the catalogue's input schemas, as Rex does.
//
// Rex refuses a request that leaves out a required top-level field
// ("validating input: validating root: required: missing properties:
// [...]"), or whose
// fields have the wrong type, an unknown enum value, or a number out of
// range (decoding them into typed fields). It ignores fields it doesn't
// know, and a null is as good as leaving the field out. atlantis does the
// same, so a client that works here works there: before, atlantis took
// requests Rex refuses (a split with no side, say) and the client's bug
// only showed against Rex.

var (
	schemasOnce  sync.Once
	inputSchemas map[string]any // control method -> input_schema
	blockSchemas map[string]any // block method ("com.superlogical.terminal.resize") -> args_schema
)

func loadSchemas() {
	inputSchemas = map[string]any{}
	blockSchemas = map[string]any{}
	cat := help()
	methods, _ := cat["methods"].([]any)
	for _, m := range methods {
		mo, _ := m.(map[string]any)
		name, _ := mo["name"].(string)
		if s, ok := mo["input_schema"]; ok && name != "" {
			inputSchemas[name] = s
		}
	}
	types, _ := cat["block_types"].([]any)
	for _, t := range types {
		to, _ := t.(map[string]any)
		ms, _ := to["methods"].([]any)
		for _, m := range ms {
			mo, _ := m.(map[string]any)
			inv, _ := mo["invoke"].(map[string]any)
			name, _ := inv["method"].(string)
			if s, ok := mo["args_schema"]; ok && name != "" {
				blockSchemas[name] = s
			}
		}
	}
}

// methodRevisions: the API revision each method came in, below which Rex
// refuses it with revision_too_low (probed on the official server: every
// method called at revision 0). Methods of revision 0 aren't listed.
var methodRevisions = map[string]int{
	"com.superlogical.terminal.modes":                  3,
	"com.superlogical.terminal.blob_read":              6,
	"session.set_layer_state":                          9,
	"com.superlogical.terminal.upload_begin":           11,
	"com.superlogical.terminal.download_begin":         13,
	"com.superlogical.terminal.ports":                  15,
	"focus_history.reverse":                            19,
	"client.undo_close":                                20,
	"session.transfer_window":                          22,
	"com.superlogical.fs.upload_begin":                 23,
	"com.superlogical.fs.download_begin":               23,
	"com.superlogical.terminal.program_resume_records": 24,
	"server.pairing.open":                              30,
	"server.pairing.confirm":                           30,
	"server.pairing.reject":                            30,
	"server.pairing.close":                             30,
	"server.pairing.remove":                            30,
}

// checkRevision refuses a method newer than the connection's revision, as
// Rex does, before looking at its arguments.
func checkRevision(method string, rev int) error {
	need, ok := methodRevisions[method]
	if !ok || rev >= need {
		return nil
	}
	return &apiError{"revision_too_low", fmt.Sprintf(
		"method %q needs API revision %d, but this connection uses revision %d (the server supports %d to %d)",
		method, need, rev, apiMinRevision, apiRevision)}
}

// validateRequest checks a request's payload against its method's schema.
// A method the catalogue doesn't describe isn't checked.
func validateRequest(method string, a object) error {
	schemasOnce.Do(loadSchemas)
	if method == "client.action" {
		return checkClientAction(a)
	}
	if s, ok := inputSchemas[method]; ok {
		if _, has := a["idempotency_key"]; has && idempotentMethods[method] {
			// Checked when it's used (idempotency.go): Rex ignores it below
			// API revision 26, whatever it holds.
			b := maps.Clone(a)
			delete(b, "idempotency_key")
			a = b
		}
		if err := checkValue(s, map[string]any(a), "root"); err != nil {
			return err
		}
		return checkRules(method, a)
	}
	if s, ok := blockSchemas[method]; ok {
		// A block method: the block, and its arguments.
		var missing []string
		for _, k := range []string{"session_id", "block_id"} {
			if _, ok := a[k]; !ok {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			return requiredError("root", missing)
		}
		for _, k := range []string{"session_id", "block_id"} {
			if err := checkValue(map[string]any{"type": "string"}, a[k], "root."+k); err != nil {
				return err
			}
		}
		args, present := a["args"]
		if !present || args == nil {
			args = map[string]any{}
		}
		if err := decodeAsRex(method, s, args); err != nil {
			return err
		}
		// Rex calls the arguments the root, as its message says.
		return checkValue(s, args, "root")
	}
	return nil
}

// checkRules: what a schema can't say.
func checkRules(method string, a object) error {
	switch method {
	case "session.new_split":
		if str(a, "anchor_id") != "" && str(a, "window_id") != "" {
			return bad("input: validating: anchor_id and window_id are mutually exclusive")
		}
	}
	return nil
}

func requiredError(path string, missing []string) error {
	sort.Strings(missing)
	// Go's %q of the list, as Rex prints it: ["columns" "rows"].
	return bad(fmt.Sprintf("validating input: validating %s: required: missing properties: %q", path, missing))
}

func typeError(path, want string, v any) error {
	return bad(fmt.Sprintf("decoding input: %s: want %s, got %s", strings.TrimPrefix(path, "root."), want, jsonType(v)))
}

// checkValue checks v against schema s (the subset of JSON Schema the
// catalogue uses). Unknown properties are allowed, as Rex allows them.
func checkValue(s any, v any, path string) error {
	switch sv := s.(type) {
	case bool:
		if !sv {
			return bad(fmt.Sprintf("decoding input: %s is not allowed", strings.TrimPrefix(path, "root.")))
		}
		return nil
	case map[string]any:
		if v == nil {
			return nil // as good as absent
		}
		if alts, ok := sv["anyOf"].([]any); ok {
			var first error
			for _, alt := range alts {
				err := checkValue(alt, v, path)
				if err == nil {
					first = nil
					break
				}
				if first == nil {
					first = err
				}
			}
			if first != nil {
				return first
			}
		}
		if t, ok := sv["type"]; ok && !typeMatches(t, v) {
			return typeError(path, typeName(t), v)
		}
		if e, ok := sv["enum"].([]any); ok {
			found := false
			for _, x := range e {
				if x == v {
					found = true
					break
				}
			}
			if !found {
				return bad(fmt.Sprintf("decoding input: %s: %v is not one of %s", strings.TrimPrefix(path, "root."), v, enumList(e)))
			}
		}
		if n, ok := number(v); ok {
			if min, ok := sv["minimum"].(float64); ok && n < min {
				return bad(fmt.Sprintf("decoding input: %s: %v is less than %v", strings.TrimPrefix(path, "root."), n, min))
			}
			if max, ok := sv["maximum"].(float64); ok && n > max {
				return bad(fmt.Sprintf("decoding input: %s: %v is more than %v", strings.TrimPrefix(path, "root."), n, max))
			}
		}
		switch x := v.(type) {
		case map[string]any:
			// Required fields at the top level only: Rex checks those
			// against the schema, and nested objects only by decoding
			// them (a client.key whose key leaves fields out is let be).
			if req, ok := sv["required"].([]any); ok && path == "root" {
				var missing []string
				for _, r := range req {
					if k, ok := r.(string); ok {
						if _, present := x[k]; !present {
							missing = append(missing, k)
						}
					}
				}
				if len(missing) > 0 {
					return requiredError(path, missing)
				}
			}
			props, _ := sv["properties"].(map[string]any)
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if ps, ok := props[k]; ok {
					if err := checkValue(ps, x[k], path+"."+k); err != nil {
						return err
					}
				} else if extra, ok := sv["additionalProperties"].(map[string]any); ok {
					// A map's values (an environment, say); unknown fields
					// of a record (additionalProperties false) are let be.
					if err := checkValue(extra, x[k], path+"."+k); err != nil {
						return err
					}
				}
			}
		case []any:
			if n, ok := sv["minItems"].(float64); ok && float64(len(x)) < n {
				return bad(fmt.Sprintf("decoding input: %s: wants at least %v items", strings.TrimPrefix(path, "root."), n))
			}
			if n, ok := sv["maxItems"].(float64); ok && float64(len(x)) > n {
				return bad(fmt.Sprintf("decoding input: %s: wants at most %v items", strings.TrimPrefix(path, "root."), n))
			}
			if items, ok := sv["items"]; ok {
				for i, e := range x {
					if err := checkValue(items, e, fmt.Sprintf("%s[%d]", path, i)); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func typeMatches(t any, v any) bool {
	switch tv := t.(type) {
	case string:
		return isType(tv, v)
	case []any:
		for _, x := range tv {
			if s, ok := x.(string); ok && isType(s, v) {
				return true
			}
		}
		return false
	}
	return true
}

func isType(t string, v any) bool {
	switch t {
	case "null":
		return v == nil
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "number":
		_, ok := number(v)
		return ok
	case "integer":
		n, ok := number(v)
		return ok && n == math.Trunc(n) && !math.IsInf(n, 0)
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	}
	return true
}

// number: a JSON number, or a Go integer (from a script's call).
func number(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case int32:
		return float64(x), true
	case uint64:
		return float64(x), true
	case uint32:
		return float64(x), true
	}
	return 0, false
}

func typeName(t any) string {
	switch tv := t.(type) {
	case string:
		return tv
	case []any:
		var names []string
		for _, x := range tv {
			if s, ok := x.(string); ok && s != "null" {
				names = append(names, s)
			}
		}
		return strings.Join(names, " or ")
	}
	return "a value"
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64, float32, int, int64, int32, uint64, uint32:
		if n, _ := number(x); n == math.Trunc(n) {
			return "integer"
		}
		return "number"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	}
	return fmt.Sprintf("%T", v)
}

func enumList(e []any) string {
	parts := make([]string, len(e))
	for i, x := range e {
		parts[i] = fmt.Sprint(x)
	}
	return strings.Join(parts, ", ")
}

// checkActionArgs checks an action's arguments against the schema its
// client declared, saying what is wrong as Rex does: missing required
// property "x", unknown property "x", "x" must be integer, not string.
func checkActionArgs(schema map[string]any, v any, path string) error {
	name := func(p string) string { return strconv.Quote(p) }
	if t, ok := schema["type"]; ok && v != nil && !typeMatches(t, v) {
		if path == "" {
			return fmt.Errorf("must be %s, not %s", typeName(t), jsonType(v))
		}
		return fmt.Errorf("%s must be %s, not %s", name(path), typeName(t), jsonType(v))
	}
	if e, ok := schema["enum"].([]any); ok && v != nil {
		found := false
		for _, x := range e {
			found = found || reflect.DeepEqual(x, v)
		}
		if !found {
			return fmt.Errorf("%s is not one of the allowed values", name(path))
		}
	}
	join := func(k string) string {
		if path == "" {
			return k
		}
		return path + "." + k
	}
	if o, isObj := v.(map[string]any); isObj || v == nil && path == "" {
		props, _ := schema["properties"].(map[string]any)
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				if k, _ := r.(string); k != "" {
					if _, has := o[k]; !has {
						return fmt.Errorf("missing required property %s", name(join(k)))
					}
				}
			}
		}
		keys := make([]string, 0, len(o))
		for k := range o {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ps, known := props[k].(map[string]any)
			if !known {
				if schema["additionalProperties"] == false {
					return fmt.Errorf("unknown property %s", name(join(k)))
				}
				continue
			}
			if err := checkActionArgs(ps, o[k], join(k)); err != nil {
				return err
			}
		}
	}
	if a, ok := v.([]any); ok {
		if items, ok := schema["items"].(map[string]any); ok {
			for i, x := range a {
				if err := checkActionArgs(items, x, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// checkClientAction refuses a client.action request as Rex 1.0.2 does
// (measured): its fields decoded into ClientActionInput, then the action
// required. Fields it doesn't know are ignored; args is checked by
// runAction.
func checkClientAction(a object) error {
	goJSON := map[string]string{"float64": "number", "bool": "bool", "[]interface {}": "array",
		"map[string]interface {}": "object", "string": "string"}
	for _, f := range []struct{ name, into string }{
		{"action", "Go struct field ClientActionInput.action of type string"},
		{"origin", "Go struct field ClientActionInput.origin of type apitypes.ActionOrigin"},
		{"session_id", "Go value of type string"},
		{"block_id", "Go value of type string"},
	} {
		v, ok := a[f.name]
		if !ok || v == nil {
			continue
		}
		if _, isStr := v.(string); !isStr {
			return bad(fmt.Sprintf("client action request: decoding client.action input: json: cannot unmarshal %s into %s",
				goJSON[fmt.Sprintf("%T", v)], f.into))
		}
	}
	if s, _ := a["action"].(string); s == "" {
		return bad("client action request: action is required")
	}
	return nil
}

// rexRequestStructs: the Go struct Rex decodes a block method's arguments
// into, where its name is known, so a field of the wrong type is refused in
// Rex's words ("decoding input: json: cannot unmarshal number into Go
// struct field SetStepReq.step of type string").
var rexRequestStructs = map[string]string{
	"com.superlogical.onboarding.set_step": "SetStepReq",
}

func decodeAsRex(method string, schema, args any) error {
	name := rexRequestStructs[method]
	a, _ := args.(map[string]any)
	sc, _ := schema.(map[string]any)
	props, _ := sc["properties"].(map[string]any)
	if name == "" || a == nil {
		return nil
	}
	goType := map[string]string{"string": "string", "boolean": "bool"}
	for k, v := range a {
		p, _ := props[k].(map[string]any)
		want, _ := p["type"].(string)
		if v == nil || goType[want] == "" || jsonType(v) == want {
			continue
		}
		return bad(fmt.Sprintf("decoding input: json: cannot unmarshal %s into Go struct field %s.%s of type %s",
			jsonKindName(v), name, k, goType[want]))
	}
	return nil
}
