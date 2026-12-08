package config

// rex.action's checks and rex.invoke's limits, as Rex 1.0.2 has them
// (measured with rex config check and rex do). A mistake is an error
// diagnostic that leaves the action out; the file goes on loading.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	lua "github.com/undefinedopcode/gopher-lua"
)

// actionFields: rex.action's fields and their Lua types, in the order
// their types are checked (Rex's order is a Go map's: any order is its).
var actionFields = []struct{ name, typ string }{
	{"name", "string"}, {"title", "string"}, {"run", "function"},
	{"description", "string"}, {"category", "string"}, {"keywords", "string"},
	{"args", "table"}, {"repeats", "boolean"},
}

var actionNameRe = regexp.MustCompile(`^[a-z0-9_]+$`)

var shorthandTypes = map[string]bool{
	"string": true, "number": true, "integer": true, "boolean": true,
	"object": true, "array": true, "any": true,
}

const (
	msgActionLate = "rex.action: an action is defined when the file loads and cannot be added while it runs"
	msgYieldBody  = "coroutine.yield: an action's body cannot yield, only a coroutine that the body creates can"
	// maxInvokeDepth: rex.invoke calls active at once; the next fails.
	maxInvokeDepth = 15
)

// checkAction reads rex.action's argument: the reason it is refused (""
// when it isn't), and warnings for fields Rex doesn't know.
func checkAction(v lua.LValue) (refused string, warnings []string) {
	t, ok := v.(*lua.LTable)
	if !ok {
		return "rex.action: expected a table, got " + v.Type().String(), nil
	}
	known := map[string]bool{}
	for _, f := range actionFields {
		known[f.name] = true
	}
	var unknown []string
	var badKey lua.LValue
	t.ForEach(func(k, _ lua.LValue) {
		s, ok := k.(lua.LString)
		switch {
		case !ok:
			if badKey == nil {
				badKey = k
			}
		case !known[string(s)]:
			unknown = append(unknown, string(s))
		}
	})
	if badKey != nil {
		return "rex.action: field names must be strings, got " + badKey.Type().String(), nil
	}
	for _, f := range actionFields {
		if fv := t.RawGetString(f.name); fv != lua.LNil && fv.Type().String() != f.typ {
			return fmt.Sprintf("rex.action: field %q must be a %s, got %s", f.name, f.typ, fv.Type().String()), nil
		}
	}
	for _, f := range []string{"name", "title", "run"} {
		if fv := t.RawGetString(f); fv == lua.LNil || fv == lua.LString("") {
			return fmt.Sprintf("rex.action: field %q is required", f), nil
		}
	}
	name := string(t.RawGetString("name").(lua.LString))
	switch {
	case strings.Contains(name, "."):
		return fmt.Sprintf("rex.action: action name %q: a dotted name belongs to a client or a block type", name), nil
	case !actionNameRe.MatchString(name):
		return fmt.Sprintf("rex.action: action name %q must match [a-z0-9_]+", name), nil
	}
	if args, ok := t.RawGetString("args").(*lua.LTable); ok {
		if msg := checkShorthand(args); msg != "" {
			return `rex.action: field "args": ` + msg, nil
		}
	}
	sort.Strings(unknown)
	for _, f := range unknown {
		warnings = append(warnings, fmt.Sprintf("rex.action: field %q is not supported by this version of Rex and was ignored", f))
	}
	return "", warnings
}

// checkShorthand: args is a JSON Schema when it has a type, else names
// and their types ("string", "number?", …).
func checkShorthand(args *lua.LTable) string {
	if args.RawGetString("type") != lua.LNil {
		return ""
	}
	type entry struct {
		k, v lua.LValue
	}
	var entries []entry
	args.ForEach(func(k, v lua.LValue) { entries = append(entries, entry{k, v}) })
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].k.String() < entries[j].k.String() })
	for _, e := range entries {
		name, ok := e.k.(lua.LString)
		if !ok {
			return "shorthand names must be strings, got " + e.k.Type().String()
		}
		typ, ok := e.v.(lua.LString)
		if !ok {
			return fmt.Sprintf("shorthand type for %q must be a string, got %s", string(name), e.v.Type().String())
		}
		if !shorthandTypes[strings.TrimSuffix(string(typ), "?")] {
			return fmt.Sprintf("unknown shorthand type %q for %q", string(typ), string(name))
		}
	}
	return ""
}

var absPosition = regexp.MustCompile(`^(/[^:\n]*|[A-Za-z]:\\[^:\n]*):(\d+):`)

// basePosition: an error's leading "/path/to/init.lua:3:" as "init.lua:3:".
func basePosition(msg string) string {
	m := absPosition.FindStringSubmatchIndex(msg)
	if m == nil {
		return msg
	}
	return filepath.Base(msg[m[2]:m[3]]) + msg[m[3]:]
}

// whereFull: the Lua line calling in, as its chunk names it (the file's
// whole path), past Go functions between.
func (c *Config) whereFull() string {
	for level := 1; level < 16; level++ {
		w := strings.TrimSuffix(strings.TrimSpace(c.state.Where(level)), ":")
		if w == "" {
			break
		}
		if !strings.HasPrefix(w, "[G]") {
			return w
		}
	}
	return c.Path
}

// guardYield: coroutine.yield in an action's own body says why it can't,
// as Rex does; everywhere else it is Lua's.
func (c *Config) guardYield() {
	L := c.state
	co, ok := L.GetGlobal("coroutine").(*lua.LTable)
	if !ok {
		return
	}
	orig, ok := co.RawGetString("yield").(*lua.LFunction)
	if !ok || orig.GFunction == nil {
		return
	}
	yield := orig.GFunction
	co.RawSetString("yield", L.NewFunction(func(T *lua.LState) int {
		if T == c.state && c.host != nil && c.do == nil {
			T.RaiseError("%s", msgYieldBody)
		}
		return yield(T) // as it was: a yield is its return
	}))
}

// invokeOwn runs one of the file's own actions for rex.invoke, nested no
// deeper than Rex allows: its result and nil, or nil and why.
func (c *Config) invokeOwn(L *lua.LState, a *Action, info object, args object) int {
	if c.invokeDepth >= maxInvokeDepth {
		L.Push(lua.LNil)
		L.Push(lua.LString(fmt.Sprintf("%s: rex.invoke: recursion limit 16 exceeded invoking %q", c.whereFull(), a.Record["name"])))
		return 2
	}
	c.invokeDepth++
	err := L.CallByParam(lua.P{Fn: a.run, NRet: 1, Protect: true}, toLua(L, info), toLua(L, args))
	c.invokeDepth--
	if err != nil {
		if c.do != nil && c.do.stopped {
			L.RaiseError("%s", stopMarker)
		}
		L.Push(lua.LNil)
		L.Push(lua.LString(shortError(err)))
		return 2
	}
	L.Push(lua.LNil) // the result is already pushed; nil beside it, as Rex
	return 2
}
