package config

// The rest of Rex's Lua API that a configuration commonly uses, as Rex has
// it (probed on its server): rex.session.<method>, rex.exec,
// rex.layout.horizontal / vertical, and rex.json.

import (
	"encoding/json"
	"errors"
	"math"

	lua "github.com/undefinedopcode/gopher-lua"
)

func (c *Config) installRex(rex *lua.LTable) {
	L := c.state

	// rex.session.view{} is rex.call('session.view', {session_id = <the
	// action's>}): any method by name, session_id filled in when left out.
	session := L.NewTable()
	meta := L.NewTable()
	meta.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(2)
		L.Push(L.NewFunction(func(L *lua.LState) int {
			payload := tableArg(L, 1)
			if _, ok := payload["session_id"]; !ok {
				if sid, _ := c.runCtx["session_id"].(string); sid != "" {
					payload["session_id"] = sid
				}
			}
			return c.callResult(L, "rex.session."+name, "session."+name, payload)
		}))
		return 1
	}))
	L.SetMetatable(session, meta)
	rex.RawSetString("session", session)

	// rex.layout.horizontal(ratio, a, b): side by side; vertical: stacked.
	layout := rex.RawGetString("layout").(*lua.LTable)
	for _, dir := range []string{"horizontal", "vertical"} {
		layout.RawSetString(dir, L.NewFunction(func(L *lua.LState) int {
			sp := L.NewTable()
			sp.RawSetString("direction", lua.LString(dir))
			sp.RawSetString("ratio", lua.LNumber(L.CheckNumber(1)))
			sp.RawSetString("before", L.CheckTable(2))
			sp.RawSetString("after", L.CheckTable(3))
			out := L.NewTable()
			out.RawSetString("split", sp)
			L.Push(out)
			return 1
		}))
	}

	js := L.NewTable()
	js.RawSetString("encode", L.NewFunction(func(L *lua.LState) int {
		// What can't be encoded is nil and why, in Rex's words.
		fail := func(msg string) int {
			L.Push(lua.LNil)
			L.Push(lua.LString("rex.json.encode: " + msg))
			return 2
		}
		if msg := jsonUnencodable(L.Get(1), map[*lua.LTable]bool{}); msg != "" {
			return fail(msg)
		}
		v, err := fromLua(L.Get(1))
		if err != nil {
			return fail(err.Error())
		}
		var data []byte
		if o, ok := L.Get(2).(*lua.LTable); ok && lua.LVAsBool(o.RawGetString("indent")) {
			data, err = json.MarshalIndent(v, "", "  ")
		} else {
			data, err = json.Marshal(v)
		}
		if err != nil {
			return fail(err.Error())
		}
		L.Push(lua.LString(data))
		return 1
	}))
	js.RawSetString("decode", L.NewFunction(func(L *lua.LState) int {
		var v any
		if err := json.Unmarshal([]byte(L.CheckString(1)), &v); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(toLua(L, v))
		return 1
	}))
	rex.RawSetString("json", js)

	rex.RawSetString("exec", c.execTable())
}

// tableArg: argument n as a table of named values ({} when left out).
func tableArg(L *lua.LState, n int) object {
	v := L.Get(n)
	if v == lua.LNil {
		return object{}
	}
	p, err := fromLua(v)
	if o, ok := p.(object); ok && err == nil {
		return o
	}
	if t, isT := v.(*lua.LTable); isT && t.Len() == 0 { // {} reads as an empty array
		return object{}
	}
	L.ArgError(n, "must be a table of named values")
	return nil
}

// callResult calls a control method as the running action: its result, or
// nil and "code: message", as Rex gives a failed call (never raised). While
// the file loads there's no one to call as: nil and why, and a warning.
func (c *Config) callResult(L *lua.LState, what, method string, payload object) int {
	if c.host == nil {
		msg := what + " works only while an action runs"
		c.warn("%s", msg)
		L.Push(lua.LNil)
		L.Push(lua.LString(msg))
		return 2
	}
	out, err := c.host.Call(L.Context(), method, payload)
	if err != nil {
		msg := err.Error()
		var coded interface{ Code() string }
		if errors.As(err, &coded) {
			msg = coded.Code() + ": " + msg
		}
		L.Push(lua.LNil)
		L.Push(lua.LString(msg))
		return 2
	}
	L.Push(toLua(L, out))
	return 1
}

// jsonUnencodable: why rex.json.encode can't encode v, as Rex says it, or
// "". inside holds the tables v is in.
func jsonUnencodable(v lua.LValue, inside map[*lua.LTable]bool) string {
	switch x := v.(type) {
	case lua.LNumber:
		if math.IsInf(float64(x), 0) || math.IsNaN(float64(x)) {
			return "cannot encode infinity or NaN as JSON"
		}
	case *lua.LFunction:
		return "cannot encode Lua function as JSON"
	case *lua.LUserData, *lua.LState:
		return "cannot encode Lua " + x.Type().String() + " as JSON"
	case *lua.LTable:
		if inside[x] {
			return "cannot encode a table that contains itself"
		}
		inside[x] = true
		defer delete(inside, x)
		msg := ""
		x.ForEach(func(k, val lua.LValue) {
			if msg == "" {
				msg = jsonUnencodable(k, inside)
			}
			if msg == "" {
				msg = jsonUnencodable(val, inside)
			}
		})
		return msg
	}
	return ""
}
