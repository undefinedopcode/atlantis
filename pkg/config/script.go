package config

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	lua "github.com/undefinedopcode/gopher-lua"
)

// A client's own scripts (client.set_script), as tuxosaurus has Rex's:
// key handlers that run on the server when that client sends a key.
//
//	rex.bind('ctrl+n', function(ctx, key) … return true end)  -- true: consumed
//	rex.bind('ctrl+b>x', fn)                 -- after a prefix the client tracks
//	rex.bind('ctrl+shift+t', 'action', args?) -- an ordinary binding
//	rex.unbind('ctrl+n', action?)
//	rex.call(method, payload) → reply        -- while a handler runs, as the client
//	rex.log(…)
//	rex.action{…}, rex.set(…)                -- accepted as Rex does: a diagnostic, no effect
//
// Unlike init.lua the scripts are sandboxed: the base, table, string and math
// libraries only, without load, dofile, require, print and the like. Loading
// has ScriptTimeout, and so has each handler. Which keys reach handlers is
// settled when the scripts load: a handler bound later (from a handler) only
// hears keys one bound at load time; one unbound stops.

// ScriptTimeout bounds loading the scripts, and each handler.
var ScriptTimeout = 5 * time.Second

// ValidKey, when set, says whether a canonical key stroke names a real key
// (the server sets it from the terminal's key table); a script's binding of
// any other is a diagnostic.
var ValidKey func(stroke string) bool

// ScriptSource is one script: a name for messages, and the Lua.
type ScriptSource struct{ Name, Source string }

// Script is a client's loaded scripts. Layer, Interests and Diagnostics
// don't change once loaded.
type Script struct {
	Interests   []string // single keys with handlers, sorted (set_script's bindings)
	Diagnostics []any
	layer       object
	wants       map[string]bool // key sequences ("a>b") with handlers at load

	mu       sync.Mutex // one handler at a time
	state    *lua.LState
	handlers []scriptHandler
	loaded   bool
	host     Host // while a handler runs
	logf     func(string, ...any)
	where    string
	actions  int // rex.action declarations, which nothing offers
}

type scriptHandler struct {
	keys []string
	fn   *lua.LFunction
}

// LoadScript runs the sources in order. An error in any is the error; there
// is then no Script.
func LoadScript(ctx context.Context, sources []ScriptSource, logf func(string, ...any)) (*Script, error) {
	L := lua.NewState(lua.Options{SkipOpenLibs: true})
	for _, lib := range []struct {
		name string
		open lua.LGFunction
	}{{lua.BaseLibName, lua.OpenBase}, {lua.TabLibName, lua.OpenTable}, {lua.StringLibName, lua.OpenString}, {lua.MathLibName, lua.OpenMath}} {
		L.Push(L.NewFunction(lib.open))
		L.Push(lua.LString(lib.name))
		L.Call(1, 0)
	}
	for _, name := range []string{"dofile", "loadfile", "load", "loadstring", "collectgarbage", "print",
		"require", "module", "newproxy", "_printregs"} {
		L.SetGlobal(name, lua.LNil)
	}
	s := &Script{state: L, logf: logf, Diagnostics: []any{}, Interests: []string{}, wants: map[string]bool{}}
	var bindings, removals []any
	s.install(&bindings, &removals)
	ctx, cancel := context.WithTimeout(ctx, ScriptTimeout)
	defer cancel()
	L.SetContext(ctx)
	for i, src := range sources {
		name := src.Name
		if name == "" {
			name = fmt.Sprintf("script-%d.lua", i+1)
		}
		fn, err := L.Load(strings.NewReader(src.Source), name)
		if err == nil {
			L.Push(fn)
			err = L.PCall(0, 0, nil)
		}
		if err != nil {
			L.RemoveContext()
			L.Close()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, fmt.Errorf("%s: took longer than %s to load", name, ScriptTimeout)
			}
			// As Rex words it: the file, then Lua's message.
			return nil, errors.New(name + ": " + shortError(err))
		}
	}
	L.RemoveContext()
	s.loaded = true
	// As Rex: a client script may declare actions, but nothing offers them
	// (yet); it says so once, and loads.
	switch s.actions {
	case 0:
	case 1:
		s.Diagnostics = append(s.Diagnostics, object{"severity": "warning",
			"message": "1 action defined here is not offered anywhere. Actions in a client script run from a later version of Rex"})
	default:
		s.Diagnostics = append(s.Diagnostics, object{"severity": "warning",
			"message": fmt.Sprintf("%d actions defined here are not offered anywhere. Actions in a client script run from a later version of Rex", s.actions)})
	}
	for _, h := range s.handlers {
		s.wants[strings.Join(h.keys, ">")] = true
		if len(h.keys) == 1 && !slices.Contains(s.Interests, h.keys[0]) {
			s.Interests = append(s.Interests, h.keys[0])
		}
	}
	sort.Strings(s.Interests)
	s.layer = object{"name": "client script", "bindings": bindings, "removals": removals}
	if bindings == nil {
		s.layer["bindings"] = []any{}
	}
	if removals == nil {
		s.layer["removals"] = []any{}
	}
	return s, nil
}

// Layer is the scripts' bindings as a keymap layer: handlers as
// client.key.forward.
func (s *Script) Layer() object { return s.layer }

// Wants: a handler was bound to this sequence ("ctrl+b>x") at load.
func (s *Script) Wants(seq []string) bool { return s.wants[strings.Join(seq, ">")] }

// Close ends the Lua state, once any handler running in it ends.
func (s *Script) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != nil {
		s.state.Close()
		s.state = nil
	}
}

// Key runs the handlers bound to any of the sequences (a key spelled
// logically and physically), newest first, until one returns true.
func (s *Script) Key(ctx context.Context, seqs [][]string, ctxInfo, key object, host Host) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == nil {
		return false, nil
	}
	for i := len(s.handlers) - 1; i >= 0; i-- {
		h := s.handlers[i]
		match := false
		for _, seq := range seqs {
			if s.Wants(seq) && slices.Equal(h.keys, seq) {
				match = true
			}
		}
		if !match {
			continue
		}
		hctx, cancel := context.WithTimeout(ctx, ScriptTimeout)
		L := s.state
		L.SetContext(hctx)
		s.host = host
		err := L.CallByParam(lua.P{Fn: h.fn, NRet: 1, Protect: true}, toLua(L, ctxInfo), toLua(L, key))
		var ret lua.LValue = lua.LNil
		if err == nil {
			ret = L.Get(-1)
			L.Pop(1)
		}
		s.host = nil
		L.RemoveContext()
		timedOut := errors.Is(hctx.Err(), context.DeadlineExceeded)
		cancel()
		if err != nil {
			if timedOut {
				return false, &ActionError{Msg: fmt.Sprintf("a key handler for %s ran longer than %s", strings.Join(h.keys, ">"), ScriptTimeout)}
			}
			return false, &ActionError{Msg: shortError(err)}
		}
		if ret == lua.LTrue {
			return true, nil
		}
	}
	return false, nil
}

func (s *Script) at(L *lua.LState) string {
	return strings.TrimSuffix(strings.TrimSpace(L.Where(1)), ":")
}

func (s *Script) warn(L *lua.LState, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if s.loaded {
		if s.logf != nil {
			s.logf("client script: %s: %s", s.at(L), msg)
		}
		return
	}
	s.Diagnostics = append(s.Diagnostics, object{"severity": "warning", "source": s.at(L), "message": msg})
}

// fail is warn's error: a part of the script that was skipped.
func (s *Script) fail(L *lua.LState, msg string) {
	if s.loaded {
		if s.logf != nil {
			s.logf("client script: %s: %s", s.at(L), msg)
		}
		return
	}
	s.Diagnostics = append(s.Diagnostics, object{"severity": "error", "source": s.at(L), "message": msg})
}

func (s *Script) install(bindings, removals *[]any) {
	L := s.state
	rex := L.NewTable()
	L.SetGlobal("rex", rex)
	rex.RawSetString("bind", L.NewFunction(func(L *lua.LState) int {
		spec, ok := L.Get(1).(lua.LString)
		if !ok || spec == "" {
			s.warn(L, "rex.bind needs a key string")
			return 0
		}
		mode, keys, err := parseKeys(string(spec))
		if err != nil {
			s.warn(L, "rex.bind: %v", err)
			return 0
		}
		for _, k := range keys {
			if ValidKey != nil && !ValidKey(k.(string)) {
				s.warn(L, "rex.bind: no such key: %s", k)
				return 0
			}
		}
		rec := object{"keys": keys, "source": s.at(L)}
		if mode != "" {
			rec["mode"] = mode
		}
		switch target := L.Get(2).(type) {
		case *lua.LFunction:
			if mode != "" {
				s.warn(L, "rex.bind %s: a handler can't be bound in a mode", spec)
				return 0
			}
			rec["action"] = "client.key.forward"
			ks := make([]string, len(keys))
			for i, k := range keys {
				ks[i] = k.(string)
			}
			s.handlers = append(s.handlers, scriptHandler{keys: ks, fn: target})
		case lua.LString:
			if target == "" {
				s.warn(L, "rex.bind %s needs an action name or a function", spec)
				return 0
			}
			rec["action"] = string(target)
			if v := L.Get(3); v != lua.LNil {
				args, err := fromLua(v)
				if _, isObj := args.(object); err != nil || !isObj {
					s.warn(L, "rex.bind %s: args must be a table of named values", spec)
					return 0
				}
				rec["args"] = args
			}
		default:
			s.warn(L, "rex.bind %s needs an action name or a function", spec)
			return 0
		}
		if !s.loaded {
			*bindings = append(*bindings, rec)
		}
		return 0
	}))
	rex.RawSetString("unbind", L.NewFunction(func(L *lua.LState) int {
		mode, keys, err := parseKeys(L.CheckString(1))
		if err != nil {
			s.warn(L, "rex.unbind: %v", err)
			return 0
		}
		action := L.OptString(2, "")
		if mode == "" && (action == "" || action == "client.key.forward") {
			s.handlers = slices.DeleteFunc(s.handlers, func(h scriptHandler) bool {
				return sameKeys(toAny(h.keys), keys)
			})
		}
		if !s.loaded {
			r := object{"keys": keys}
			if mode != "" {
				r["mode"] = mode
			}
			if action != "" {
				r["action"] = action
			}
			*removals = append(*removals, r)
		}
		return 0
	}))
	rex.RawSetString("call", L.NewFunction(func(L *lua.LState) int {
		if s.host == nil {
			L.RaiseError("rex.call works only while a key handler runs")
		}
		out, err := s.host.Call(L.Context(), L.CheckString(1), argsAt(L, 2))
		if err != nil {
			raise(L, err)
		}
		L.Push(toLua(L, out))
		return 1
	}))
	// What init.lua has, as Rex takes it in a client script: an action is
	// checked as there and counted, but not offered; a setting is ignored.
	rex.RawSetString("action", L.NewFunction(func(L *lua.LState) int {
		refused, warnings := checkAction(L.Get(1))
		if refused != "" {
			s.fail(L, refused)
			return 0
		}
		for _, w := range warnings {
			s.warn(L, "%s", w)
		}
		if !s.loaded {
			s.actions++
		}
		return 0
	}))
	rex.RawSetString("set", L.NewFunction(func(L *lua.LState) int {
		s.warn(L, "rex.set: settings are set in the server's init.lua, so this call has no effect")
		return 0
	}))
	rex.RawSetString("log", L.NewFunction(func(L *lua.LState) int {
		parts := make([]string, L.GetTop())
		for i := range parts {
			parts[i] = L.ToStringMeta(L.Get(i + 1)).String()
		}
		if s.logf != nil {
			s.logf("client script: %s", strings.Join(parts, " "))
		}
		return 0
	}))
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, x := range ss {
		out[i] = x
	}
	return out
}
