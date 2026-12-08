package config

// Scripts, as rex do runs them: a Lua file run once from top to bottom,
// that keeps running while it has event handlers (rex.on) or timers.
//
//	rex.session_id, rex.block_id, rex.args  -- where it runs, and its arguments
//	rex.on(event, fn(ctx, ev))              -- at the top level only
//	rex.wait(event, filter?, timeout?) → ev | nil, 'timeout'
//	rex.sleep(seconds)
//	rex.after(seconds, fn(ctx)), rex.every(seconds, fn(ctx)) → timer (t:cancel())
//	rex.stop(code?)                         -- ends the script, with that status
//	rex.invoke(name, args?) → result | nil, why -- an action: the script's own, else
//	                                           -- the server's (init.lua's, a block's)
//
// and the rest of the API init.lua has (rex.call, rex.session.*, rex.exec,
// rex.block.call, rex.client.queue, rex.json, rex.layout, rex.action).
// rex.client.queue performs the action straight away, on the app the
// command line targets. io.popen and os.execute are gone (use rex.exec).

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"time"

	lua "github.com/undefinedopcode/gopher-lua"
)

// MaxTimers is how many timers a script may have at once.
const MaxTimers = 1024

// DoOptions is what a script runs with: the command line supplies the
// connection (Host, Events) and the app to perform on (Queue).
type DoOptions struct {
	Name   string // the file, for messages ("-e" for inline Lua)
	Source string
	Dir    string // where require looks, besides the usual places
	Args   object

	SessionID, BlockID string
	SessionLabel       string // for the status line
	All                bool   // hearing every session, and the server's events

	Host Host
	// Events: the server's event messages ({"payload": {type, payload}}),
	// as the connection receives them; closed when it ends.
	Events <-chan object
	// Invoke runs a server action (client.action) where given.
	Invoke func(ctx context.Context, name string, args object, sessionID, blockID string) (any, error)
	// Queue performs one of the app's own actions.
	Queue func(ctx context.Context, action string, args object, sessionID, blockID string) error
	// Status says the script carries on: "listening: 2 handlers, …".
	Status func(line string)
	// Failed reports an error in a handler or timer (the script goes on).
	Failed func(msg string)
	// Diagnostic reports a warning or an error ("a.lua:3: rex.action: …")
	// once the script has ended, as rex do prints them.
	Diagnostic func(severity, msg string)
	FailFast   bool
	For        time.Duration // 0: no limit
}

// DoResult: what the script returned (Value, when Returned), and the
// status to exit with.
type DoResult struct {
	Value    any
	Returned bool
	Code     int
}

// DoError is an error that ends a script: it exits with status 1.
type DoError struct{ Msg string }

func (e *DoError) Error() string { return e.Msg }

type doRun struct {
	opts     DoOptions
	top      bool // the top level is running: rex.on works
	handlers []doHandler
	timers   map[int]*doTimer
	nextID   int
	due      chan int
	pending  []object // events rex.wait passed over, for the handlers
	stopped  bool
	code     int
	fatal    string // why it stops with status 1 regardless of pcall
}

type doHandler struct {
	event string
	fn    *lua.LFunction
}

type doTimer struct {
	id       int
	fn       *lua.LFunction
	every    time.Duration // 0: once
	next     time.Time
	t        *time.Timer
	canceled bool
}

// errStop unwinds Lua for rex.stop.
const stopMarker = "\x00rex.stop"

// Do runs a script until it ends: its top level returns with no handlers
// or timers left, rex.stop, --for, its session ending, or ctx.
func Do(ctx context.Context, o DoOptions) (DoResult, error) {
	run := &doRun{opts: o, timers: map[int]*doTimer{}, due: make(chan int, 64)}
	c := &Config{Path: o.Name, logf: o.Host.Logf, do: run}
	L := lua.NewState()
	c.state = L
	defer L.Close()
	defer func() {
		if o.Diagnostic == nil {
			return
		}
		for _, d := range c.Diagnostics {
			if d, ok := d.(object); ok {
				o.Diagnostic(fmt.Sprint(d["severity"]), fmt.Sprintf("%v: %v", d["source"], d["message"]))
			}
		}
	}()
	if pkg, ok := L.GetGlobal("package").(*lua.LTable); ok && o.Dir != "" {
		pkg.RawSetString("path", lua.LString(filepath.Join(o.Dir, "?.lua")+";"+filepath.Join(o.Dir, "?", "init.lua")+";"+
			lua.LVAsString(pkg.RawGetString("path"))))
	}
	if io, ok := L.GetGlobal("io").(*lua.LTable); ok {
		io.RawSetString("popen", lua.LNil)
	}
	if os, ok := L.GetGlobal("os").(*lua.LTable); ok {
		os.RawSetString("execute", lua.LNil)
	}
	c.install()
	c.installDo(run)
	c.host = o.Host
	home := c.scriptCtx()
	L.SetContext(ctx)

	fn, err := L.Load(strings.NewReader(o.Source), o.Name)
	if err != nil {
		return DoResult{}, &DoError{Msg: shortError(err)}
	}
	var res DoResult
	run.top = true
	c.runCtx = home
	L.Push(fn)
	defer c.stopExec(0) // the rest end with the script
	c.execScope = scopeTop
	err = L.PCall(0, 1, nil)
	c.stopExec(scopeTop) // what the top level started ends with it
	c.execScope = scopeScript
	run.top = false
	if run.fatal != "" {
		return DoResult{}, &DoError{Msg: run.fatal}
	}
	if run.stopped {
		return DoResult{Code: run.code}, nil
	}
	if err != nil {
		return DoResult{}, &DoError{Msg: shortError(err)}
	}
	if v := L.Get(-1); v != lua.LNil {
		res.Value, err = fromLua(v)
		res.Returned = err == nil
	}
	L.Pop(1)

	if !run.alive() {
		return res, nil
	}
	if o.Status != nil {
		o.Status(run.statusLine())
	}
	var limit <-chan time.Time
	if o.For > 0 {
		t := time.NewTimer(o.For)
		defer t.Stop()
		limit = t.C
	}
	defer run.cancelAll()
	for !run.stopped && run.alive() {
		if len(run.pending) > 0 {
			m := run.pending[0]
			run.pending = run.pending[1:]
			c.dispatch(m)
		} else {
			select {
			case <-ctx.Done():
				return res, nil
			case <-limit:
				return res, nil
			case m, ok := <-o.Events:
				if !ok {
					return res, &DoError{Msg: "the connection to the server ended"}
				}
				c.dispatch(m)
			case id := <-run.due:
				c.fire(id)
			case <-c.execWake:
				// Output for rex.exec.start's callbacks, as handlers run.
				if err := c.deliverAll(); err != nil && !run.stopped && run.fatal == "" {
					if run.opts.FailFast {
						run.fatal = shortError(err)
					} else if run.opts.Failed != nil {
						run.opts.Failed(shortError(err))
					}
				}
			}
		}
		if run.fatal != "" {
			return DoResult{}, &DoError{Msg: run.fatal}
		}
	}
	if run.stopped {
		res.Code = run.code
	}
	return res, nil
}

func (r *doRun) alive() bool {
	return len(r.handlers) > 0 || r.activeTimers() > 0
}

func (r *doRun) activeTimers() int {
	n := 0
	for _, t := range r.timers {
		if !t.canceled {
			n++
		}
	}
	return n
}

func (r *doRun) cancelAll() {
	for _, t := range r.timers {
		t.canceled = true
		if t.t != nil {
			t.t.Stop()
		}
	}
}

func plural(n int, one string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", one)
	}
	return fmt.Sprintf("%d %ss", n, one)
}

func (r *doRun) statusLine() string {
	var parts []string
	verb := "running"
	if len(r.handlers) > 0 {
		verb = "listening"
		parts = append(parts, plural(len(r.handlers), "handler"))
	}
	if n := r.activeTimers(); n > 0 {
		parts = append(parts, plural(n, "timer"))
	}
	if len(r.handlers) > 0 {
		switch {
		case r.opts.All:
			parts = append(parts, "every session")
		case r.opts.SessionID != "":
			label := r.opts.SessionLabel
			if label == "" {
				label = r.opts.SessionID
			}
			parts = append(parts, "session "+label)
		}
	}
	return verb + ": " + strings.Join(parts, ", ") + "; Ctrl-C to stop"
}

// scriptCtx: the ctx of the script's own top level and timers.
func (c *Config) scriptCtx() object {
	o := object{}
	if c.do.opts.SessionID != "" {
		o["session_id"] = c.do.opts.SessionID
	}
	if c.do.opts.BlockID != "" {
		o["block_id"] = c.do.opts.BlockID
	}
	return o
}

// event is a server event message made into what a handler sees: its
// fields directly on it, with type, session_id and payload (and for a
// block's event block_id, creator_name and name); names are what rex.on
// can call it.
type event struct {
	ev    object
	names []string
}

func flatten(m object) (event, bool) {
	p, _ := m["payload"].(object)
	kind, _ := p["type"].(string)
	fields, _ := p["payload"].(object)
	if kind == "" {
		return event{}, false
	}
	ev := object{}
	if kind == "session_event" {
		sid, _ := fields["session_id"].(string)
		inner, _ := fields["event"].(object)
		kind, _ = inner["type"].(string)
		fields, _ = inner["payload"].(object)
		ev["session_id"] = sid
	} else if sid, ok := fields["session_id"].(string); ok {
		ev["session_id"] = sid
	}
	names := []string{kind}
	own := fields
	if kind == "block_event" {
		creator, _ := fields["creator_name"].(string)
		name, _ := fields["name"].(string)
		ev["block_id"] = fields["block_id"]
		ev["creator_name"] = creator
		ev["name"] = name
		own, _ = fields["payload"].(object)
		names = append(names, creator+"."+name)
		if short, ok := strings.CutPrefix(creator, "com.superlogical."); ok {
			names = append(names, short+"."+name)
		}
	} else if bid, ok := fields["block_id"].(string); ok {
		ev["block_id"] = bid
	}
	for k, v := range own {
		if _, taken := ev[k]; !taken {
			ev[k] = v
		}
	}
	ev["type"] = kind
	if own == nil {
		own = object{}
	}
	ev["payload"] = own
	return event{ev: ev, names: names}, true
}

func (e event) is(name string) bool {
	for _, n := range e.names {
		if n == name {
			return true
		}
	}
	return false
}

// heard: whether the script hears it (another session's, or the server's
// without --all, it doesn't).
func (r *doRun) heard(e event) bool {
	if r.opts.All {
		return true
	}
	if e.ev["type"] == "session_destroyed" {
		return false
	}
	sid, _ := e.ev["session_id"].(string)
	return sid != "" && (r.opts.SessionID == "" || sid == r.opts.SessionID)
}

func (c *Config) dispatch(m object) {
	run := c.do
	e, ok := flatten(m)
	if !ok {
		return
	}
	if !run.opts.All && run.opts.SessionID != "" && e.ev["type"] == "session_destroyed" && e.ev["session_id"] == run.opts.SessionID {
		run.stopped = true // the session it hears is gone
		return
	}
	if !run.heard(e) {
		return
	}
	for _, h := range run.handlers {
		if run.stopped || !e.is(h.event) {
			continue
		}
		ctxInfo := object{}
		for _, k := range []string{"session_id", "block_id"} {
			if v, ok := e.ev[k].(string); ok && v != "" {
				ctxInfo[k] = v
			}
		}
		c.call(h.fn, ctxInfo, toLua(c.state, ctxInfo), toLua(c.state, e.ev))
	}
}

// call runs a handler or timer, reporting an error and carrying on.
func (c *Config) call(fn *lua.LFunction, ctxInfo object, args ...lua.LValue) {
	run := c.do
	L := c.state
	c.runCtx = ctxInfo
	err := L.CallByParam(lua.P{Fn: fn, NRet: 0, Protect: true}, args...)
	c.runCtx = c.scriptCtx()
	if err == nil || run.stopped || run.fatal != "" {
		return
	}
	if run.opts.FailFast {
		run.fatal = shortError(err) // reported as the script's error
	} else if run.opts.Failed != nil {
		run.opts.Failed(shortError(err))
	}
}

func (c *Config) fire(id int) {
	run := c.do
	t := run.timers[id]
	if t == nil || t.canceled {
		return
	}
	home := c.scriptCtx()
	c.call(t.fn, home, toLua(c.state, home))
	if t.every == 0 {
		t.canceled = true
		delete(run.timers, id)
		return
	}
	if t.canceled {
		delete(run.timers, id)
		return
	}
	// The next tick from the last due one; ticks missed while busy are one.
	now := time.Now()
	for !t.next.After(now) {
		t.next = t.next.Add(t.every)
	}
	run.schedule(t, t.next.Sub(now))
}

func (r *doRun) schedule(t *doTimer, d time.Duration) {
	if d == forever {
		return // math.huge: it never comes
	}
	id := t.id
	t.t = time.AfterFunc(d, func() { r.due <- id })
}

// forever: a wait of math.huge seconds, or any too long for a Duration,
// which Rex takes for no limit.
const forever = time.Duration(math.MaxInt64)

// luaSeconds: n seconds as a Duration; forever if it's too many to count.
func luaSeconds(n lua.LNumber) time.Duration {
	f := float64(n) * float64(time.Second)
	if math.IsNaN(f) || f >= float64(math.MaxInt64) {
		return forever
	}
	return time.Duration(f)
}

func (c *Config) installDo(run *doRun) {
	L := c.state
	rex := L.GetGlobal("rex").(*lua.LTable)
	if run.opts.SessionID != "" {
		rex.RawSetString("session_id", lua.LString(run.opts.SessionID))
	}
	if run.opts.BlockID != "" {
		rex.RawSetString("block_id", lua.LString(run.opts.BlockID))
	}
	args := run.opts.Args
	if args == nil {
		args = object{}
	}
	argsT, _ := toLua(L, args).(*lua.LTable)
	if argsT == nil {
		argsT = L.NewTable()
	}
	rex.RawSetString("args", argsT)

	rex.RawSetString("on", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		fn := L.CheckFunction(2)
		if !run.top {
			L.RaiseError("rex.on works only at the script's top level")
		}
		run.handlers = append(run.handlers, doHandler{event: name, fn: fn})
		return 0
	}))
	rex.RawSetString("stop", L.NewFunction(func(L *lua.LState) int {
		run.stopped, run.code = true, L.OptInt(1, 0)
		L.RaiseError("%s", stopMarker)
		return 0
	}))
	// os.exit ends the script as rex.stop does (as in rex do), rather than
	// the program: true or nothing is 0, false 1.
	if os, ok := L.GetGlobal("os").(*lua.LTable); ok {
		os.RawSetString("exit", L.NewFunction(func(L *lua.LState) int {
			code := 0
			switch v := L.Get(1).(type) {
			case lua.LBool:
				if !v {
					code = 1
				}
			case lua.LNumber:
				code = int(v)
			}
			run.stopped, run.code = true, code
			L.RaiseError("%s", stopMarker)
			return 0
		}))
	}
	rex.RawSetString("sleep", L.NewFunction(func(L *lua.LState) int {
		d := luaSeconds(L.CheckNumber(1))
		ctx := L.Context()
		var due <-chan time.Time
		if d != forever {
			t := time.NewTimer(d)
			defer t.Stop()
			due = t.C
		}
		select {
		case <-due:
		case <-ctx.Done():
			L.RaiseError("interrupted")
		}
		return 0
	}))
	rex.RawSetString("wait", L.NewFunction(func(L *lua.LState) int { return c.luaWait(L) }))
	timer := func(every bool) lua.LGFunction {
		return func(L *lua.LState) int {
			secs := float64(L.CheckNumber(1))
			fn := L.CheckFunction(2)
			if every && secs <= 0 {
				L.ArgError(1, "the interval must be more than 0")
			}
			if run.activeTimers() >= MaxTimers {
				run.fatal = fmt.Sprintf("more than %d timers at once", MaxTimers)
				run.stopped, run.code = true, 1
				L.RaiseError("%s", stopMarker)
			}
			run.nextID++
			d := luaSeconds(lua.LNumber(secs))
			t := &doTimer{id: run.nextID, fn: fn, next: time.Now().Add(d)}
			if every {
				t.every = d
			}
			run.timers[t.id] = t
			run.schedule(t, d)
			h := L.NewTable()
			h.RawSetString("active", L.NewFunction(func(L *lua.LState) int {
				L.Push(lua.LBool(!t.canceled))
				return 1
			}))
			h.RawSetString("cancel", L.NewFunction(func(L *lua.LState) int {
				t.canceled = true
				if t.t != nil {
					t.t.Stop()
				}
				return 0
			}))
			L.Push(h)
			return 1
		}
	}
	rex.RawSetString("after", L.NewFunction(timer(false)))
	rex.RawSetString("every", L.NewFunction(timer(true)))
	rex.RawSetString("invoke", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(1)
		args := tableArg(L, 2)
		if a := c.Find(name); a != nil { // the script's own
			info := object{"origin": "script"}
			for k, v := range c.runCtx {
				info[k] = v
			}
			return c.invokeOwn(L, a, info, args)
		}
		if run.opts.Invoke == nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(fmt.Sprintf("the configuration file defines no action %q", name)))
			return 2
		}
		sid, _ := c.runCtx["session_id"].(string)
		bid, _ := c.runCtx["block_id"].(string)
		out, err := run.opts.Invoke(L.Context(), name, args, sid, bid)
		if err != nil {
			// The server's message, as Rex gives it: no code.
			L.Push(lua.LNil)
			L.Push(lua.LString(serverMessage(err)))
			return 2
		}
		L.Push(toLua(L, out))
		L.Push(lua.LNil)
		return 2
	}))
}

// serverMessage: a server's error without its code (pkg/client's errors
// have ServerMessage), else its text.
func serverMessage(err error) string {
	var m interface{ ServerMessage() string }
	if errors.As(err, &m) {
		return m.ServerMessage()
	}
	return err.Error()
}

// luaWait is rex.wait(event, filter?, timeout?): the next event so named
// that the filter (a table of fields, or a function) matches. Events it
// passes over are kept for the handlers.
func (c *Config) luaWait(L *lua.LState) int {
	run := c.do
	name := L.CheckString(1)
	filter := L.Get(2)
	var timeout <-chan time.Time
	if n, ok := L.Get(3).(lua.LNumber); ok && luaSeconds(n) != forever {
		t := time.NewTimer(luaSeconds(n))
		defer t.Stop()
		timeout = t.C
	}
	matches := func(e event) bool {
		if !e.is(name) || !run.heard(e) {
			return false
		}
		switch f := filter.(type) {
		case *lua.LTable:
			ok := true
			f.ForEach(func(k, v lua.LValue) {
				got, _ := fromLua(v)
				if fmt.Sprint(e.ev[k.String()]) != fmt.Sprint(got) {
					ok = false
				}
			})
			return ok
		case *lua.LFunction:
			if err := L.CallByParam(lua.P{Fn: f, NRet: 1, Protect: true}, toLua(L, e.ev)); err != nil {
				L.RaiseError("rex.wait filter: %s", shortError(err))
			}
			r := lua.LVAsBool(L.Get(-1))
			L.Pop(1)
			return r
		}
		return true
	}
	ctx := L.Context()
	for {
		select {
		case <-ctx.Done():
			L.RaiseError("interrupted")
		case <-timeout:
			L.Push(lua.LNil)
			L.Push(lua.LString("timeout"))
			return 2
		case m, ok := <-run.opts.Events:
			if !ok {
				L.RaiseError("the connection to the server ended")
			}
			e, good := flatten(m)
			if good && matches(e) {
				L.Push(toLua(L, e.ev))
				return 1
			}
			if len(run.handlers) > 0 && len(run.pending) < 4096 {
				run.pending = append(run.pending, m)
			}
		}
	}
}
