package server

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/undefinedopcode/atlantis/pkg/term"
)

// termEnv is a terminal's env option, as Rex has it: each name's value, or
// nil to take it out of the server's environment. It's saved with the
// terminal, and applies again when it's restored.
type termEnv map[string]*string

// parseTermEnv reads env: a string sets a variable, a number its decimal
// text, null or false takes it out; Rex's words for the rest.
func parseTermEnv(v any) (termEnv, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("env must be an object of variables")
	}
	te := termEnv{}
	for name, val := range m {
		switch {
		case name == "":
			return nil, fmt.Errorf("env has a variable with an empty name")
		case strings.Contains(name, "="):
			return nil, fmt.Errorf("env variable name %q must not contain =", name)
		case strings.ContainsRune(name, 0):
			return nil, fmt.Errorf("env variable name %q must not contain a NUL byte", name)
		}
		switch x := val.(type) {
		case string:
			if strings.ContainsRune(x, 0) {
				return nil, fmt.Errorf("env %s value must not contain a NUL byte", name)
			}
			te[name] = &x
		case float64:
			str := strconv.FormatFloat(x, 'f', -1, 64)
			te[name] = &str
		case nil:
			te[name] = nil
		case bool:
			if x {
				return nil, fmt.Errorf("env %s must be a string, a number, or null or false to remove it, got true", name)
			}
			te[name] = nil
		default:
			return nil, fmt.Errorf("env %s must be a string, a number, or null or false to remove it, got %s", name, jsonKind(val))
		}
	}
	return te, nil
}

func jsonKind(v any) string {
	switch v.(type) {
	case []any:
		return "an array"
	case map[string]any:
		return "an object"
	}
	return fmt.Sprintf("%T", v)
}

// parsePathPrepend reads path_prepend: directories, in order.
func parsePathPrepend(v any) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("path_prepend must be an array of directories")
	}
	var out []string
	for _, d := range list {
		str, ok := d.(string)
		if !ok {
			return nil, fmt.Errorf("path_prepend must be an array of directories")
		}
		if str != "" {
			out = append(out, str)
		}
	}
	return out, nil
}

// apply: the variables to set (sorted), and to take out, with prepend in
// front of PATH (env's, else the server's).
func (te termEnv) apply(prepend []string) (set, unset []string) {
	for name, val := range te {
		if val == nil {
			unset = append(unset, name)
		} else if name != "PATH" || len(prepend) == 0 {
			set = append(set, name+"="+*val)
		}
	}
	if len(prepend) > 0 {
		base, ok := os.Getenv("PATH"), true
		if val, in := te["PATH"]; in {
			base, ok = "", val != nil
			if ok {
				base = *val
			}
		}
		dirs := append([]string{}, prepend...)
		if ok && base != "" {
			dirs = append(dirs, base)
		}
		set = append(set, "PATH="+strings.Join(dirs, string(filepath.ListSeparator)))
		unset = slices.DeleteFunc(unset, func(n string) bool { return n == "PATH" })
	}
	sort.Strings(set)
	sort.Strings(unset)
	return set, unset
}

// saved: as JSON keeps it (a value, or null).
func (te termEnv) saved() map[string]any {
	out := make(map[string]any, len(te))
	for name, val := range te {
		if val == nil {
			out[name] = nil
		} else {
			out[name] = *val
		}
	}
	return out
}

// setsVar: the options set or take out name.
func setsVar(o term.Options, name string) bool {
	return slices.Contains(o.Unset, name) || slices.ContainsFunc(o.Env, func(e string) bool { return strings.HasPrefix(e, name+"=") })
}
