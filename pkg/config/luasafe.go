package config

import (
	lua "github.com/undefinedopcode/gopher-lua"
)

// The configuration file runs inside the server, as Rex's does, so it may
// not end the program that runs it or wait on its standard input. Rex
// (measured, 1.0.2) refuses both with these words; rex do scripts keep
// stdin, and os.exit ends the script as rex.stop does (installDo).
const (
	msgNoExit     = "os.exit: this script cannot end the program that runs it, so return or call error() instead"
	msgDofile     = "dofile: a file name is required, because this script cannot read stdin"
	msgLoadfile   = "loadfile: a file name is required, because this script cannot read stdin"
	msgIORead     = "io.read: this script cannot read stdin, so open a file with io.open or io.input first"
	msgIOLines    = "io.lines: a file name is required, because this script cannot read stdin"
	msgStdinRead  = "io.stdin:read: this script cannot read stdin"
	msgStdinLines = "io.stdin:lines: this script cannot read stdin"
)

// guard wraps orig: check runs first and may raise; then orig, with the
// same arguments, its upvalues its own.
func guard(L *lua.LState, orig lua.LValue, check func(L *lua.LState)) *lua.LFunction {
	fn, _ := orig.(*lua.LFunction)
	return L.NewFunction(func(L *lua.LState) int {
		check(L)
		if fn == nil {
			return 0
		}
		top := L.GetTop()
		args := make([]lua.LValue, top)
		for i := range args {
			args[i] = L.Get(i + 1)
		}
		L.CallByParam(lua.P{Fn: fn, NRet: lua.MultRet, Protect: false}, args...)
		return L.GetTop() - top
	})
}

// installConfigGuards keeps a configuration file from exiting the server
// or reading its stdin.
func installConfigGuards(L *lua.LState) {
	if os, ok := L.GetGlobal("os").(*lua.LTable); ok {
		os.RawSetString("exit", L.NewFunction(func(L *lua.LState) int {
			L.RaiseError("%s", msgNoExit)
			return 0
		}))
	}
	noName := func(msg string) func(L *lua.LState) {
		return func(L *lua.LState) {
			if L.GetTop() == 0 || L.Get(1) == lua.LNil {
				L.RaiseError("%s", msg)
			}
		}
	}
	L.SetGlobal("dofile", guard(L, L.GetGlobal("dofile"), noName(msgDofile)))
	L.SetGlobal("loadfile", guard(L, L.GetGlobal("loadfile"), noName(msgLoadfile)))

	io, ok := L.GetGlobal("io").(*lua.LTable)
	if !ok {
		return
	}
	stdin := io.RawGetString("stdin")
	input := io.RawGetString("input")
	// readsStdin: the default input is still stdin.
	readsStdin := func(L *lua.LState) bool {
		fn, ok := input.(*lua.LFunction)
		if !ok {
			return false
		}
		L.CallByParam(lua.P{Fn: fn, NRet: 1, Protect: false})
		cur := L.Get(-1)
		L.Pop(1)
		return cur == stdin
	}
	io.RawSetString("read", guard(L, io.RawGetString("read"), func(L *lua.LState) {
		if readsStdin(L) {
			L.RaiseError("%s", msgIORead)
		}
	}))
	io.RawSetString("lines", guard(L, io.RawGetString("lines"), func(L *lua.LState) {
		if (L.GetTop() == 0 || L.Get(1) == lua.LNil) && readsStdin(L) {
			L.RaiseError("%s", msgIOLines)
		}
	}))
	// The file methods are shared, so stdin's are refused by who calls them.
	if ud, ok := stdin.(*lua.LUserData); ok {
		if mt, ok := ud.Metatable.(*lua.LTable); ok {
			if methods, ok := mt.RawGetString("__index").(*lua.LTable); ok {
				for name, msg := range map[string]string{"read": msgStdinRead, "lines": msgStdinLines} {
					methods.RawSetString(name, guard(L, methods.RawGetString(name), func(L *lua.LState) {
						if L.Get(1) == stdin {
							L.RaiseError("%s", msg)
						}
					}))
				}
			}
		}
	}
}
