package config

// rex.exec and rex.exec.start, as Rex 1.0.2 has them (measured with rex do
// and the docs' reference):
//
//   - rex.exec(argv, opts?) runs a program (no shell) and waits for it.
//     The result is {code, signal?, stdout?, stderr?, timed_out?, ok}:
//     code is -1 when a signal ended it, stdout and stderr are what it
//     printed ("" for nothing; left out with stdout = false), timed_out is
//     there only when true. A program that can't start is nil and
//     "<program>: <why>"; so is an empty argv, in Rex's words.
//   - rex.exec.start(argv, opts?) starts one and returns a handle (a
//     userdata): h:wait([seconds]), h:write(data), h:close_stdin(),
//     h:kill([signal]), h:running() and h.pid. stdin = true keeps stdin
//     open for h:write; stdout and stderr may be functions, called with each
//     piece of output, and the result then leaves that stream out. Pieces
//     are delivered while h:wait waits, and by a script's loop while it
//     idles (not during rex.sleep).
//   - A command lasts as long as the work that started it: one started by
//     a script's or init.lua's top level stops when that finishes, one an
//     action starts when the action returns, and the rest when the script
//     ends. detach = true lets it outlive all of them. A running command
//     doesn't keep a script going.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	lua "github.com/undefinedopcode/gopher-lua"
)

type streamMode int

const (
	streamCapture streamMode = iota
	streamDiscard
	streamCallback
)

type execOpts struct {
	cwd       string
	env       []string
	stdin     *string // a string written, then closed
	stdinOpen bool    // stdin = true (start): open for h:write
	out, err  streamMode
	outCb     *lua.LFunction
	errCb     *lua.LFunction
	timeout   time.Duration // forever: none
	detach    bool
}

// execProc is a started command.
type execProc struct {
	cmd      *exec.Cmd
	argv0    string
	stdin    io.WriteCloser // stdin = true
	closed   bool           // h:close_stdin
	outBuf   *bytes.Buffer  // captured streams
	errBuf   *bytes.Buffer
	detach   bool
	scope    int // the work that started it (Config.execScope)
	timedOut atomic.Bool

	mu     sync.Mutex
	pieces []execPiece // output for callbacks, not yet delivered
	wake   chan struct{}
	done   chan struct{} // closed once it has exited and its output is read
}

type execPiece struct {
	fn     *lua.LFunction
	stream string
	data   string
}

const (
	scopeScript = 1 // a script's handlers and timers: until it ends
	scopeTop    = 2 // a top level: until it finishes
)

func (c *Config) execTable() *lua.LTable {
	L := c.state
	t := L.NewTable()
	t.RawSetString("start", L.NewFunction(c.luaExecStart))
	mt := L.NewTable()
	mt.RawSetString("__call", L.NewFunction(func(L *lua.LState) int {
		L.Remove(1) // the table itself
		return c.luaExec(L)
	}))
	L.SetMetatable(t, mt)
	return t
}

// execArgs reads argv and opts (at 1 and 2). A mistake Rex answers with nil
// and a message comes back as msg.
func (c *Config) execArgs(L *lua.LState, start bool) (argv []string, o execOpts, msg string) {
	argvT := L.CheckTable(1)
	for i := 1; i <= argvT.Len(); i++ {
		argv = append(argv, lua.LVAsString(argvT.RawGetInt(i)))
	}
	if len(argv) == 0 || argv[0] == "" {
		return nil, o, "rex.exec: argv is empty, but it needs at least the program to run"
	}
	opts, _ := L.Get(2).(*lua.LTable)
	opt := func(name string) lua.LValue {
		if opts == nil {
			return lua.LNil
		}
		return opts.RawGetString(name)
	}
	if opts != nil {
		opts.ForEach(func(k, _ lua.LValue) {
			switch k.String() {
			case "cwd", "env", "clear_env", "stdin", "timeout", "stdout", "stderr", "text":
			case "detach":
				if start {
					return
				}
				fallthrough
			default:
				c.warn("rex.exec: option %q is not supported by this version of Rex and was ignored", k.String())
			}
		})
	}
	for _, s := range []struct {
		name string
		mode *streamMode
		cb   **lua.LFunction
	}{{"stdout", &o.out, &o.outCb}, {"stderr", &o.err, &o.errCb}} {
		switch v := opt(s.name).(type) {
		case *lua.LNilType:
		case lua.LBool:
			if !v {
				*s.mode = streamDiscard
			}
		case *lua.LFunction:
			if !start {
				return nil, o, "rex.exec: " + s.name + " = function needs rex.exec.start, because rex.exec returns the output only when the command exits"
			}
			*s.mode, *s.cb = streamCallback, v
		default:
			return nil, o, fmt.Sprintf("rex.exec: %s must be true, false or a function, got %s", s.name, v.Type().String())
		}
	}
	if s, ok := opt("cwd").(lua.LString); ok {
		o.cwd = string(s)
	}
	env := os.Environ()
	if lua.LVAsBool(opt("clear_env")) {
		env = nil
	}
	if t, ok := opt("env").(*lua.LTable); ok {
		t.ForEach(func(k, v lua.LValue) {
			name := k.String()
			kept := env[:0]
			for _, e := range env {
				if !strings.HasPrefix(e, name+"=") {
					kept = append(kept, e)
				}
			}
			env = kept
			if v != lua.LFalse && v != lua.LNil {
				env = append(env, name+"="+v.String())
			}
		})
	}
	o.env = env
	switch v := opt("stdin").(type) {
	case lua.LString:
		s := string(v)
		o.stdin = &s
	case lua.LBool:
		o.stdinOpen = bool(v) && start
	}
	o.timeout = forever
	if n, ok := opt("timeout").(lua.LNumber); ok && n > 0 {
		o.timeout = luaSeconds(n)
	}
	o.detach = start && lua.LVAsBool(opt("detach"))
	return argv, o, ""
}

// startExec starts argv. Its output for callbacks wakes the script's loop.
func (c *Config) startExec(argv []string, o execOpts) (*execProc, error) {
	// Those that have ended and have nothing left to deliver go.
	kept := c.procs[:0]
	for _, q := range c.procs {
		q.mu.Lock()
		idle := len(q.pieces) == 0
		q.mu.Unlock()
		if !q.exited() || !idle {
			kept = append(kept, q)
		}
	}
	c.procs = kept
	if c.execWake == nil {
		c.execWake = make(chan struct{}, 1)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir, cmd.Env = o.cwd, o.env
	p := &execProc{cmd: cmd, argv0: argv[0], detach: o.detach, scope: c.execScope,
		wake: make(chan struct{}, 1), done: make(chan struct{})}
	if p.scope == 0 {
		p.scope = scopeScript
	}
	if o.stdin != nil {
		cmd.Stdin = strings.NewReader(*o.stdin)
	} else if o.stdinOpen {
		w, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		p.stdin = w
	}
	var readers []io.ReadCloser
	var streams []execPiece // which callback each reader feeds
	for _, s := range []struct {
		name string
		mode streamMode
		cb   *lua.LFunction
		buf  **bytes.Buffer
		dst  *io.Writer
		pipe func() (io.ReadCloser, error)
	}{
		{"stdout", o.out, o.outCb, &p.outBuf, &cmd.Stdout, cmd.StdoutPipe},
		{"stderr", o.err, o.errCb, &p.errBuf, &cmd.Stderr, cmd.StderrPipe},
	} {
		switch s.mode {
		case streamCapture:
			*s.buf = &bytes.Buffer{}
			*s.dst = *s.buf
		case streamCallback:
			r, err := s.pipe()
			if err != nil {
				return nil, err
			}
			readers = append(readers, r)
			streams = append(streams, execPiece{fn: s.cb, stream: s.name})
		}
	}
	if o.detach {
		detachProcess(cmd)
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var wg sync.WaitGroup
	for i, r := range readers {
		wg.Add(1)
		go func(r io.Reader, s execPiece) {
			defer wg.Done()
			buf := make([]byte, 32<<10)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					p.mu.Lock()
					p.pieces = append(p.pieces, execPiece{fn: s.fn, stream: s.stream, data: string(buf[:n])})
					p.mu.Unlock()
					p.notify(c)
				}
				if err != nil {
					return
				}
			}
		}(r, streams[i])
	}
	go func() {
		wg.Wait() // all output read before Wait, as os/exec asks
		cmd.Wait()
		close(p.done)
		p.notify(c)
	}()
	if o.timeout != forever {
		time.AfterFunc(o.timeout, func() {
			select {
			case <-p.done:
				return
			default:
			}
			p.timedOut.Store(true)
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				cmd.Process.Kill()
				return
			}
			time.AfterFunc(2*time.Second, func() {
				select {
				case <-p.done:
				default:
					cmd.Process.Kill()
				}
			})
		})
	}
	c.procs = append(c.procs, p)
	return p, nil
}

func (p *execProc) notify(c *Config) {
	select {
	case p.wake <- struct{}{}:
	default:
	}
	select {
	case c.execWake <- struct{}{}:
	default:
	}
}

func (p *execProc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// deliver calls the callbacks with the output waiting for them.
func (c *Config) deliver(p *execProc) error {
	for {
		p.mu.Lock()
		if len(p.pieces) == 0 {
			p.mu.Unlock()
			return nil
		}
		piece := p.pieces[0]
		p.pieces = p.pieces[1:]
		p.mu.Unlock()
		L := c.state
		if err := L.CallByParam(lua.P{Fn: piece.fn, NRet: 0, Protect: true}, lua.LString(piece.data)); err != nil {
			return fmt.Errorf("rex.exec: %s callback: %s", piece.stream, err.Error())
		}
	}
}

// result is what rex.exec returns for an exited command.
func (p *execProc) result(L *lua.LState) *lua.LTable {
	r := L.NewTable()
	st := p.cmd.ProcessState
	code := st.ExitCode()
	r.RawSetString("code", lua.LNumber(code))
	if ws, ok := st.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		r.RawSetString("signal", lua.LString(signalName(ws.Signal())))
	}
	if p.outBuf != nil {
		r.RawSetString("stdout", lua.LString(p.outBuf.String()))
	}
	if p.errBuf != nil {
		r.RawSetString("stderr", lua.LString(p.errBuf.String()))
	}
	timedOut := p.timedOut.Load()
	if timedOut {
		r.RawSetString("timed_out", lua.LTrue)
	}
	r.RawSetString("ok", lua.LBool(code == 0 && !timedOut))
	return r
}

func (c *Config) luaExec(L *lua.LState) int {
	argv, o, msg := c.execArgs(L, false)
	if msg != "" {
		L.Push(lua.LNil)
		L.Push(lua.LString(msg))
		return 2
	}
	p, err := c.startExec(argv, o)
	if err != nil {
		L.Push(lua.LNil)
		L.Push(lua.LString(argv[0] + ": " + err.Error()))
		return 2
	}
	ctx := L.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-p.done:
	case <-ctx.Done():
		p.cmd.Process.Kill()
		<-p.done
	}
	L.Push(p.result(L))
	return 1
}

func (c *Config) luaExecStart(L *lua.LState) int {
	argv, o, msg := c.execArgs(L, true)
	if msg != "" {
		L.Push(lua.LNil)
		L.Push(lua.LString(msg))
		return 2
	}
	p, err := c.startExec(argv, o)
	if err != nil {
		L.Push(lua.LNil)
		L.Push(lua.LString(argv[0] + ": " + err.Error()))
		return 2
	}
	ud := L.NewUserData()
	ud.Value = p
	L.SetMetatable(ud, c.handleMeta())
	L.Push(ud)
	return 1
}

// handleMeta: the metatable of rex.exec.start's handles.
func (c *Config) handleMeta() *lua.LTable {
	L := c.state
	if c.execMeta != nil {
		return c.execMeta
	}
	self := func(L *lua.LState) *execProc {
		ud := L.CheckUserData(1)
		p, ok := ud.Value.(*execProc)
		if !ok {
			L.ArgError(1, "a handle from rex.exec.start expected")
		}
		return p
	}
	fail := func(L *lua.LState, msg string) int {
		L.Push(lua.LNil)
		L.Push(lua.LString(msg))
		return 2
	}
	methods := map[string]lua.LGFunction{
		"wait": func(L *lua.LState) int {
			p := self(L)
			var timeout <-chan time.Time
			if n, ok := L.Get(2).(lua.LNumber); ok && luaSeconds(n) != forever {
				t := time.NewTimer(luaSeconds(n))
				defer t.Stop()
				timeout = t.C
			}
			ctx := L.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			for {
				if err := c.deliver(p); err != nil {
					return fail(L, err.Error())
				}
				if p.exited() {
					if err := c.deliver(p); err != nil {
						return fail(L, err.Error())
					}
					L.Push(p.result(L))
					return 1
				}
				select {
				case <-p.wake:
				case <-p.done:
				case <-timeout:
					return fail(L, "timeout")
				case <-ctx.Done():
					L.RaiseError("interrupted")
				}
			}
		},
		"write": func(L *lua.LState) int {
			p := self(L)
			data := L.CheckString(2)
			switch {
			case p.stdin == nil:
				return fail(L, "h:write: stdin is not open. Start the command with stdin = true to write to it")
			case p.closed:
				return fail(L, "h:write: stdin is closed")
			}
			if _, err := io.WriteString(p.stdin, data); err != nil {
				return fail(L, "h:write: "+err.Error())
			}
			L.Push(lua.LTrue)
			return 1
		},
		"close_stdin": func(L *lua.LState) int {
			p := self(L)
			if p.stdin != nil && !p.closed {
				p.closed = true
				p.stdin.Close()
			}
			return 0
		},
		"kill": func(L *lua.LState) int {
			p := self(L)
			sig := syscall.SIGTERM
			switch v := L.Get(2).(type) {
			case *lua.LNilType:
			case lua.LNumber:
				sig = syscall.Signal(int(v))
			case lua.LString:
				s, ok := signalByName(string(v))
				if !ok {
					return fail(L, fmt.Sprintf("h:kill: unknown signal %q", string(v)))
				}
				sig = s
			default:
				L.ArgError(2, "a signal name or number expected")
			}
			if !p.exited() {
				if err := sendSignal(p.cmd.Process, sig); err != nil && !p.exited() {
					return fail(L, "h:kill: "+err.Error())
				}
			}
			L.Push(lua.LTrue)
			return 1
		},
		"running": func(L *lua.LState) int {
			L.Push(lua.LBool(!self(L).exited()))
			return 1
		},
	}
	fns := map[string]*lua.LFunction{}
	for name, fn := range methods {
		fns[name] = L.NewFunction(fn)
	}
	mt := L.NewTable()
	mt.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		p := self(L)
		key := L.CheckString(2)
		if key == "pid" {
			L.Push(lua.LNumber(p.cmd.Process.Pid))
			return 1
		}
		if fn, ok := fns[key]; ok {
			L.Push(fn)
			return 1
		}
		L.Push(lua.LNil)
		return 1
	}))
	c.execMeta = mt
	return mt
}

// stopExec stops the commands that outlast nothing (not detached) started
// in scope, or in any scope when scope is 0.
func (c *Config) stopExec(scope int) {
	kept := c.procs[:0]
	for _, p := range c.procs {
		if p.exited() {
			continue
		}
		if !p.detach && (scope == 0 || p.scope == scope) {
			p.cmd.Process.Kill()
			continue
		}
		kept = append(kept, p)
	}
	c.procs = kept
}

// deliverAll hands each command's waiting output to its callbacks; the
// first error stops it.
func (c *Config) deliverAll() error {
	for _, p := range c.procs {
		if err := c.deliver(p); err != nil {
			return err
		}
	}
	return nil
}
