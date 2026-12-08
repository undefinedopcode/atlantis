// Package config loads the server's Lua configuration (Rex's init.lua):
// actions, key bindings, modes and hosts, and runs its actions.
//
//	rex.action{name = 'x', title = 'X', category?, description?, keywords?,
//	           args? (a JSON schema), run = function(ctx, args) … end}
//	rex.bind('ctrl+shift+n', 'x', args?)       -- 'mode/keys', 'a>b' sequences
//	rex.unbind('ctrl+shift+n', action?)        -- drops an earlier layer's binding
//	rex.mode('resize', {exclusive = true})
//	rex.host{label = 'Build', endpoints = {'build.example.ts.net'}}
//	rex.call(method, payload) → reply | nil, 'code: message' -- the control API,
//	                                           -- as the caller
//	rex.session.<method>(args)                 -- rex.call('session.<method>'), with
//	                                           -- the action's session_id
//	rex.exec(argv, opts?) → {code, ok, stdout, stderr, …} | nil, why
//	rex.json.encode(v), rex.json.decode(s)
//	rex.perform(action, args?) → result        -- a client action, on the caller
//	                                           -- now (atlantis only; Rex has none)
//	rex.block.call(creator, method, args?)     -- a block method on the action's
//	  → result | nil, 'code: message'          -- block ("com.superlogical.terminal",
//	                                           -- "write", {data = 'ls\r'})
//	rex.client.queue(action, args?)            -- one for the caller to perform once
//	                                           -- the action has returned (Rex's:
//	                                           -- client.action's client_actions)
//	rex.ui.input{title, placeholder?, value?, confirm?} → text | nil, 'cancelled'
//	rex.ui.pick{title, items = {{id, title?, subtitle?, …}}, multiple?,
//	            allow_other?} → id (or ids, or {text = …}) | nil, 'cancelled'
//	rex.layout.block{flavor, options}, rex.layout.horizontal(ratio, a, b)
//	(side by side), rex.layout.vertical(ratio, a, b) (stacked)
//	rex.log(…)
//	rex.set(key, value)                         -- a setting; atlantis knows
//	                                            -- resume.* (program resume's
//	                                            -- trust rules, see package resume)
//	rex.match.uuid, rex.match.id, rex.match.under(dir)  -- in a rule's command
//
// The file runs with Lua's standard libraries and the server's permissions;
// require finds modules beside it.
package config

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	lua "github.com/undefinedopcode/gopher-lua"

	"github.com/undefinedopcode/atlantis/pkg/resume"
)

// LoadTimeout bounds running the file itself.
var LoadTimeout = 10 * time.Second

type object = map[string]any

// DefaultPath is $REX_CONFIG, else $XDG_CONFIG_HOME/rex/init.lua.
func DefaultPath() string {
	if p := os.Getenv("REX_CONFIG"); p != "" {
		return p
	}
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "rex", "init.lua")
}

// DefaultAccountsPath is the accounts file, beside the configuration's
// default place: $XDG_CONFIG_HOME/rex/accounts.jsonc.
func DefaultAccountsPath() string {
	return filepath.Join(filepath.Dir(DefaultPath()), "accounts.jsonc")
}

// DefaultAuthorizedKeysPath is the SSH keys that sign in as the account
// (atlantis's own, not sshd's): $XDG_CONFIG_HOME/rex/authorized_keys.
func DefaultAuthorizedKeysPath() string {
	return filepath.Join(filepath.Dir(DefaultPath()), "authorized_keys")
}

// DefaultTrustedCAKeysPath is the SSH CAs whose user certificates may sign
// in (as sshd's TrustedUserCAKeys): $XDG_CONFIG_HOME/rex/trusted_user_ca_keys.
func DefaultTrustedCAKeysPath() string {
	return filepath.Join(filepath.Dir(DefaultPath()), "trusted_user_ca_keys")
}

// DefaultRevokedKeysPath is the SSH keys that may not sign in (as sshd's
// RevokedKeys, a plain list): $XDG_CONFIG_HOME/rex/revoked_keys.
func DefaultRevokedKeysPath() string {
	return filepath.Join(filepath.Dir(DefaultPath()), "revoked_keys")
}

// DefaultProxyConfigPath is the auth proxy's configuration (whose signed
// identities the proxy listener takes): $XDG_CONFIG_HOME/rex/auth-proxy.jsonc.
func DefaultProxyConfigPath() string {
	return filepath.Join(filepath.Dir(DefaultPath()), "auth-proxy.jsonc")
}

// DefaultOIDCConfigPath is the identity providers whose ID tokens sign in:
// $XDG_CONFIG_HOME/rex/oidc.jsonc.
func DefaultOIDCConfigPath() string {
	return filepath.Join(filepath.Dir(DefaultPath()), "oidc.jsonc")
}

// Host is what an action reaches while it runs: the server, as the client
// that ran it.
type Host interface {
	// Call runs a control method; errors carry Code() and Error().
	Call(ctx context.Context, method string, payload object) (any, error)
	// Perform runs an action on the client and gives its result.
	Perform(ctx context.Context, action string, args object) (any, error)
	// Prompt asks the client; the answer is {text} | {ids} | {cancelled}.
	Prompt(ctx context.Context, prompt object) (object, error)
	Logf(format string, a ...any)
}

// Deferrer is a Host that can hand actions queued with rex.client.queue back
// to whoever ran the action (as Rex's client.action reply does), rather than
// have them performed: a command line, which can't perform them itself.
type Deferrer interface {
	Defer(action string, args object) bool
}

// Action is a configured action.
type Action struct {
	Record  object // name, kind "lua", title, …, args, source
	run     *lua.LFunction
	defined string // where: the file's whole path and line
}

// Config is one load of the file. A failed load gives a Config with
// Err set and nothing else in it.
type Config struct {
	Path   string
	Exists bool
	Hash   string
	// Err is why the file didn't load (the previous Config stays in use).
	Err         error
	Actions     []Action
	Bindings    []any // {keys, action, args?, mode?}
	Removals    []any // {keys, mode?, action?}
	Modes       []any // {name, exclusive}
	Hosts       []object
	Diagnostics []any
	// Settings are rex.set's, in order (only the keys atlantis knows).
	Settings []Setting
	// Resume is the program resume rules in force with this file (nil when
	// it failed to load).
	Resume *resume.Rules

	mu     sync.Mutex // one action at a time: a Lua state isn't concurrent
	state  *lua.LState
	logf   func(string, ...any)
	host   Host   // while an action runs
	runCtx object // and its ctx (session_id, block_id, …)
	queued []queuedAction
	do     *doRun // a script run with do; nil for init.lua

	// rex.exec.start (exec.go): the commands started, the work starting
	// them now (an action's own number, or scopeTop / scopeScript), what
	// their output wakes, and the handles' metatable.
	procs       []*execProc
	execScope   int
	execWake    chan struct{}
	execMeta    *lua.LTable
	actionRuns  int
	invokeDepth int // rex.invoke calls running
}

// Setting is one rex.set: tables keep their list part under "1", "2", …
// beside their other keys, and rex.match values are {"__rexmatch": kind}.
type Setting struct {
	Key    string
	Value  any
	Source string // init.lua:12
}

type queuedAction struct {
	action string
	args   object
}

// Load reads and runs the file. A missing file is an empty configuration.
func Load(path string, logf func(string, ...any)) *Config {
	c := &Config{Path: path, logf: logf}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		c.Hash = ""
		c.buildResume()
		return c
	}
	c.Exists = true
	if err != nil {
		c.Err = err
		return c
	}
	c.Hash = hashDir(path, data)
	L := lua.NewState()
	c.state = L
	installConfigGuards(L)
	if pkg, ok := L.GetGlobal("package").(*lua.LTable); ok {
		dir := filepath.Dir(path)
		pkg.RawSetString("path", lua.LString(filepath.Join(dir, "?.lua")+";"+filepath.Join(dir, "?", "init.lua")+";"+
			lua.LVAsString(pkg.RawGetString("path"))))
	}
	c.install()
	ctx, cancel := context.WithTimeout(context.Background(), LoadTimeout)
	defer cancel()
	L.SetContext(ctx)
	fn, err := L.Load(strings.NewReader(string(data)), "@"+path)
	if err == nil {
		L.Push(fn)
		c.execScope = scopeTop
		err = L.PCall(0, 0, nil)
		c.stopExec(scopeTop) // what the top level started ends with it
		c.execScope = 0
	}
	L.RemoveContext()
	if err != nil {
		L.Close()
		return &Config{Path: path, Exists: true, Hash: c.Hash, Err: errors.New(shortError(err))}
	}
	c.buildResume()
	return c
}

// buildResume makes the resume rules from the file's resume.* settings,
// its warnings among the file's.
func (c *Config) buildResume() {
	var ops []resume.Op
	for _, st := range c.Settings {
		ops = append(ops, resume.Op{Key: st.Key, Value: st.Value, Source: st.Source})
	}
	c.Resume = resume.Build(ops, resume.Home())
	for _, d := range c.Resume.Diagnostics {
		c.Diagnostics = append(c.Diagnostics, object{"severity": "warning", "source": d.Source, "message": d.Message})
	}
}

// hashDir hashes the file and the Lua modules beside it, so a change to a
// required module changes the hash too.
func hashDir(path string, data []byte) string {
	h := sha256.New()
	h.Write(data)
	dir := filepath.Dir(path)
	var mods []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || len(mods) > 256 {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(p, ".lua") && p != path {
			mods = append(mods, p)
		}
		return nil
	})
	sort.Strings(mods)
	for _, m := range mods {
		if b, err := os.ReadFile(m); err == nil && len(b) < 4<<20 {
			h.Write([]byte(m))
			h.Write([]byte{0})
			h.Write(b)
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// Close frees the Lua state once no action is running.
func (c *Config) Close() {
	if c == nil || c.state == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopExec(0)
	c.state.Close()
	c.state = nil
}

// Find gives the configured action by name.
func (c *Config) Find(name string) *Action {
	if c == nil {
		return nil
	}
	for i := range c.Actions {
		if c.Actions[i].Record["name"] == name {
			return &c.Actions[i]
		}
	}
	return nil
}

// ErrUnknownAction: no such configured action.
var ErrUnknownAction = errors.New("unknown action")

// Run runs a configured action. ctxInfo is the Lua ctx table (session_id,
// block_id, client_id, origin). Actions queued with rex.client.queue are
// performed once it returns.
func (c *Config) Run(ctx context.Context, name string, ctxInfo, args object, host Host) (any, error) {
	a := c.Find(name)
	if a == nil {
		return nil, ErrUnknownAction
	}
	c.mu.Lock()
	if c.state == nil {
		c.mu.Unlock()
		return nil, errors.New("the configuration was reloaded")
	}
	L := c.state
	c.host, c.queued, c.runCtx = host, nil, ctxInfo
	L.SetContext(ctx)
	if args == nil {
		args = object{}
	}
	c.actionRuns++
	c.execScope = scopeTop + c.actionRuns // its commands end when it returns
	err := L.CallByParam(lua.P{Fn: a.run, NRet: 1, Protect: true}, toLua(L, ctxInfo), toLua(L, args))
	c.stopExec(c.execScope)
	c.execScope = 0
	var result any
	if err == nil {
		v := L.Get(-1)
		L.Pop(1)
		result, err = fromLua(v)
	}
	L.RemoveContext()
	queued := c.queued
	c.host, c.queued, c.runCtx = nil, nil, nil
	c.mu.Unlock()
	if err != nil {
		var le *lua.ApiError
		if errors.As(err, &le) {
			// As Rex answers: the file by its name, not its whole path.
			return nil, &ActionError{Msg: basePosition(shortError(err))}
		}
		return nil, err
	}
	for _, q := range queued {
		if d, ok := host.(Deferrer); ok && d.Defer(q.action, q.args) {
			continue
		}
		if _, err := host.Perform(ctx, q.action, q.args); err != nil {
			host.Logf("action %s: queued %s: %v", name, q.action, err)
		}
	}
	return result, nil
}

// ActionError is a Lua error raised by an action.
type ActionError struct{ Msg string }

func (e *ActionError) Error() string { return e.Msg }

func shortError(err error) string {
	msg, _, _ := strings.Cut(err.Error(), "\nstack traceback:")
	return strings.TrimSpace(msg)
}

// where: the Lua line calling in, past any Go functions between (pcall).
func (c *Config) where() string {
	for level := 1; level < 16; level++ {
		w := strings.TrimSuffix(strings.TrimSpace(c.state.Where(level)), ":")
		if w == "" {
			break
		}
		if !strings.HasPrefix(w, "[G]") {
			return filepath.Base(w)
		}
	}
	return filepath.Base(c.Path)
}

// fail reports a mistake that leaves something out, as Rex reports one
// (severity error; the rest of the file still loads).
func (c *Config) fail(format string, a ...any) {
	c.Diagnostics = append(c.Diagnostics, object{"severity": "error", "source": c.where(), "message": fmt.Sprintf(format, a...)})
}

func (c *Config) warn(format string, a ...any) {
	c.Diagnostics = append(c.Diagnostics, object{"severity": "warning", "source": c.where(), "message": fmt.Sprintf(format, a...)})
}

var (
	modeName = regexp.MustCompile(`^[a-z0-9_-]+$`)
)

func (c *Config) install() {
	L := c.state
	rex := L.NewTable()
	L.SetGlobal("rex", rex)
	L.SetFuncs(rex, map[string]lua.LGFunction{
		"action": c.luaAction, "bind": c.luaBind, "unbind": c.luaUnbind, "mode": c.luaMode, "host": c.luaHost,
		"call": c.luaCall, "perform": c.luaPerform, "log": c.luaLog, "set": c.luaSet,
		"invoke": c.luaInvoke,
	})
	c.guardYield()
	match := L.NewTable()
	// rex.match.uuid, or rex.match.uuid { prefix = "T-" } (also id and
	// name): a call gives a copy with the options, which the resume rules
	// check.
	call := L.NewTable()
	call.RawSetString("__call", L.NewFunction(func(L *lua.LState) int {
		self := L.CheckTable(1)
		m := L.NewTable()
		self.ForEach(func(k, v lua.LValue) { m.RawSet(k, v) })
		if opts, ok := L.Get(2).(*lua.LTable); ok {
			opts.ForEach(func(k, v lua.LValue) {
				if k.String() != "__rexmatch" {
					m.RawSet(k, v)
				}
			})
		}
		L.Push(m)
		return 1
	}))
	for _, kind := range []string{"uuid", "id", "name", "any"} {
		m := L.NewTable()
		m.RawSetString("__rexmatch", lua.LString(kind))
		L.SetMetatable(m, call)
		match.RawSetString(kind, m)
	}
	match.RawSetString("under", L.NewFunction(func(L *lua.LState) int {
		m := L.NewTable()
		m.RawSetString("__rexmatch", lua.LString("under"))
		m.RawSetString("dir", lua.LString(L.CheckString(1)))
		L.Push(m)
		return 1
	}))
	rex.RawSetString("match", match)
	block := L.NewTable()
	block.RawSetString("call", L.NewFunction(c.luaBlockCall))
	rex.RawSetString("block", block)
	client := L.NewTable()
	client.RawSetString("queue", L.NewFunction(c.luaQueue))
	rex.RawSetString("client", client)
	ui := L.NewTable()
	ui.RawSetString("input", L.NewFunction(func(L *lua.LState) int { return c.luaPrompt(L, "input") }))
	ui.RawSetString("pick", L.NewFunction(func(L *lua.LState) int { return c.luaPrompt(L, "pick") }))
	rex.RawSetString("ui", ui)
	layout := L.NewTable()
	layout.RawSetString("block", L.NewFunction(func(L *lua.LState) int {
		out := L.NewTable()
		out.RawSetString("block", L.CheckTable(1))
		L.Push(out)
		return 1
	}))
	layout.RawSetString("split", L.NewFunction(func(L *lua.LState) int {
		sp := L.NewTable()
		sp.RawSetString("direction", lua.LString(L.CheckString(1)))
		sp.RawSetString("ratio", lua.LNumber(L.OptNumber(2, 0.5)))
		sp.RawSetString("before", L.CheckTable(3))
		sp.RawSetString("after", L.CheckTable(4))
		out := L.NewTable()
		out.RawSetString("split", sp)
		L.Push(out)
		return 1
	}))
	rex.RawSetString("layout", layout)
	c.installRex(rex)
}

// loading: the file itself is running (init.lua's load, or a script's top
// level), so it can declare actions.
func (c *Config) loading() bool { return c.host == nil || (c.do != nil && c.do.top) }

func (c *Config) luaAction(L *lua.LState) int {
	if !c.loading() {
		L.RaiseError("%s", msgActionLate)
	}
	refused, warnings := checkAction(L.Get(1))
	if refused != "" {
		c.fail("%s", refused)
		return 0
	}
	for _, w := range warnings {
		c.warn("%s", w)
	}
	t := L.Get(1).(*lua.LTable)
	name := string(t.RawGetString("name").(lua.LString))
	rec := object{"name": name, "kind": "lua", "source": c.where()}
	for _, f := range []string{"title", "category", "description", "keywords"} {
		if v, ok := t.RawGetString(f).(lua.LString); ok {
			rec[f] = string(v)
		}
	}
	// Rex's palette group when the configuration names none.
	if rec["category"] == nil {
		rec["category"] = "Actions"
	}
	if t.RawGetString("repeats") == lua.LTrue {
		rec["repeats"] = true
	}
	if v := t.RawGetString("args"); v != lua.LNil {
		if schema, err := fromLua(v); err == nil {
			rec["args"] = schema
		}
	}
	a := Action{Record: rec, run: t.RawGetString("run").(*lua.LFunction), defined: c.whereFull()}
	if old := c.Find(name); old != nil {
		// As Rex: the later one wins.
		c.warn("action %q is already defined at %s, so this definition replaces it", name, old.defined)
		*old = a
		return 0
	}
	c.Actions = append(c.Actions, a)
	return 0
}

// luaInvoke is init.lua's rex.invoke(name, args?): only the file's own
// actions, with the ctx of the action calling.
func (c *Config) luaInvoke(L *lua.LState) int {
	name := L.CheckString(1)
	args := tableArg(L, 2)
	a := c.Find(name)
	if a == nil {
		L.Push(lua.LNil)
		L.Push(lua.LString(fmt.Sprintf("unknown action %q", name)))
		return 2
	}
	info := object{}
	for k, v := range c.runCtx {
		info[k] = v
	}
	return c.invokeOwn(L, a, info, args)
}

// parseKeys reads 'mode/ctrl+a>b' into a mode and canonical keys.
func parseKeys(spec string) (string, []any, error) {
	mode := ""
	if before, after, ok := strings.Cut(spec, "/"); ok && before != "" && modeName.MatchString(before) && after != "" {
		mode, spec = before, after
	}
	if mode == "root" {
		return "", nil, errors.New("root is not a mode name")
	}
	var keys []any
	for _, k := range strings.Split(spec, ">") {
		ck, err := CanonicalKey(k)
		if err != nil {
			return "", nil, err
		}
		keys = append(keys, ck)
	}
	return mode, keys, nil
}

func (c *Config) luaBind(L *lua.LState) int {
	if !c.loading() {
		L.RaiseError("rex.bind works only while the configuration loads")
	}
	mode, keys, err := parseKeys(L.CheckString(1))
	if err != nil {
		c.warn("rex.bind: %v", err)
		return 0
	}
	action, ok := L.Get(2).(lua.LString)
	if !ok || action == "" {
		c.warn("rex.bind %s needs an action name", L.CheckString(1))
		return 0
	}
	b := object{"keys": keys, "action": string(action)}
	if mode != "" {
		b["mode"] = mode
	}
	if v := L.Get(3); v != lua.LNil {
		args, err := fromLua(v)
		if _, isObj := args.(object); err != nil || !isObj {
			c.warn("rex.bind %s: args must be a table of named values", L.CheckString(1))
			return 0
		}
		b["args"] = args
	}
	c.Bindings = append(c.Bindings, b)
	return 0
}

func (c *Config) luaUnbind(L *lua.LState) int {
	if !c.loading() {
		L.RaiseError("rex.unbind works only while the configuration loads")
	}
	mode, keys, err := parseKeys(L.CheckString(1))
	if err != nil {
		c.warn("rex.unbind: %v", err)
		return 0
	}
	r := object{"keys": keys}
	if mode != "" {
		r["mode"] = mode
	}
	if a, ok := L.Get(2).(lua.LString); ok && a != "" {
		r["action"] = string(a)
	}
	c.Removals = append(c.Removals, r)
	return 0
}

// luaMode is rex.mode(name, {exclusive = bool}?), as Rex has it.
func (c *Config) luaMode(L *lua.LState) int {
	if !c.loading() {
		L.RaiseError("rex.mode works only while the configuration loads")
	}
	name, ok := L.Get(1).(lua.LString)
	if !ok {
		c.fail("rex.mode: expected a string, got %s", L.Get(1).Type().String())
		return 0
	}
	if !modeName.MatchString(string(name)) || name == "root" {
		c.warn("rex.mode needs a name of a-z, 0-9, _ or -")
		return 0
	}
	exclusive := false
	if t, ok := L.Get(2).(*lua.LTable); ok {
		exclusive = lua.LVAsBool(t.RawGetString("exclusive"))
	}
	c.Modes = append(c.Modes, object{"name": string(name), "exclusive": exclusive})
	return 0
}

func (c *Config) luaHost(L *lua.LState) int {
	if !c.loading() {
		L.RaiseError("rex.host works only while the configuration loads")
	}
	v, err := fromLua(L.CheckTable(1))
	h, _ := v.(object)
	if err != nil || h == nil {
		c.warn("rex.host needs a table")
		return 0
	}
	label, _ := h["label"].(string)
	var endpoints []any
	switch e := h["endpoints"].(type) {
	case []any:
		endpoints = e
	case string:
		endpoints = []any{e}
	}
	if strings.TrimSpace(label) == "" || len(endpoints) == 0 {
		c.warn("rex.host needs a label and endpoints")
		return 0
	}
	for _, e := range endpoints {
		if s, ok := e.(string); !ok || s == "" {
			c.warn("rex.host %s: endpoints must be addresses", label)
			return 0
		}
	}
	for _, old := range c.Hosts {
		if old["label"] == label {
			c.warn("rex.host %s is declared twice; the first is kept", label)
			return 0
		}
	}
	c.Hosts = append(c.Hosts, object{"label": label, "endpoints": endpoints})
	return 0
}

func (c *Config) running(L *lua.LState, what string) Host {
	if c.host == nil {
		L.RaiseError("%s works only while an action runs", what)
	}
	return c.host
}

// raise turns a host error into a Lua error, with the API code first.
func raise(L *lua.LState, err error) {
	var coded interface{ Code() string }
	if errors.As(err, &coded) {
		L.RaiseError("%s: %s", coded.Code(), err.Error())
	}
	L.RaiseError("%s", err.Error())
}

// luaCall is rex.call(method, payload?): as Rex, a failed call gives nil
// and "code: message" rather than raising.
func (c *Config) luaCall(L *lua.LState) int {
	method := L.CheckString(1)
	return c.callResult(L, "rex.call", method, tableArg(L, 2))
}

func argsAt(L *lua.LState, n int) object {
	v := L.Get(n)
	if v == lua.LNil {
		return nil
	}
	a, err := fromLua(v)
	if o, ok := a.(object); err == nil && ok {
		return o
	}
	if t, ok := v.(*lua.LTable); ok && t.Len() == 0 {
		return object{}
	}
	L.ArgError(n, "args must be a table of named values")
	return nil
}

func (c *Config) luaPerform(L *lua.LState) int {
	h := c.running(L, "rex.perform")
	out, err := h.Perform(L.Context(), L.CheckString(1), argsAt(L, 2))
	if err != nil {
		raise(L, err)
	}
	L.Push(toLua(L, out))
	return 1
}

func (c *Config) luaQueue(L *lua.LState) int {
	c.running(L, "rex.client.queue")
	action, args := L.CheckString(1), argsAt(L, 2)
	if c.do != nil { // a script: performed now, on the app it targets
		if c.do.opts.Queue == nil {
			L.RaiseError("rex.client.queue: performing %q: no app to perform it", action)
		}
		sid, _ := c.runCtx["session_id"].(string)
		bid, _ := c.runCtx["block_id"].(string)
		if err := c.do.opts.Queue(L.Context(), action, args, sid, bid); err != nil {
			L.RaiseError("rex.client.queue: performing %q: %s", action, err.Error())
		}
		return 0
	}
	c.queued = append(c.queued, queuedAction{action, args})
	return 0
}

func (c *Config) luaPrompt(L *lua.LState, kind string) int {
	h := c.running(L, "rex.ui."+kind)
	v, err := fromLua(L.CheckTable(1))
	p, _ := v.(object)
	if err != nil || p == nil {
		L.ArgError(1, "the prompt must be a table")
	}
	if t, _ := p["title"].(string); t == "" {
		L.ArgError(1, "a prompt needs a title")
	}
	p["kind"] = kind
	if kind == "pick" {
		items, _ := p["items"].([]any)
		if len(items) == 0 {
			L.ArgError(1, "a pick needs items")
		}
		for _, it := range items {
			if o, _ := it.(object); o == nil || o["id"] == nil {
				L.ArgError(1, "each item needs an id")
			}
		}
	}
	answer, err := h.Prompt(L.Context(), p)
	if err != nil {
		raise(L, err)
	}
	if cancelled, _ := answer["cancelled"].(bool); cancelled {
		L.Push(lua.LNil)
		L.Push(lua.LString("cancelled"))
		return 2
	}
	switch {
	case answer["ids"] != nil:
		ids, _ := answer["ids"].([]any)
		if multiple, _ := p["multiple"].(bool); !multiple && len(ids) == 1 {
			L.Push(toLua(L, ids[0]))
		} else {
			L.Push(toLua(L, ids))
		}
	case kind == "pick":
		L.Push(toLua(L, object{"text": answer["text"]}))
	default:
		L.Push(toLua(L, answer["text"]))
	}
	return 1
}

// luaBlockCall: a block method on the block the action runs for, as Rex's
// rex.block.call. Failures are returned (nil, "code: message"), not raised.
func (c *Config) luaBlockCall(L *lua.LState) int {
	h := c.running(L, "rex.block.call")
	creator, method := L.CheckString(1), L.CheckString(2)
	args := argsAt(L, 3)
	if args == nil {
		args = object{}
	}
	sid, _ := c.runCtx["session_id"].(string)
	bid, _ := c.runCtx["block_id"].(string)
	if sid == "" || bid == "" {
		L.Push(lua.LNil)
		L.Push(lua.LString("bad_request: the action has no block (run it from a pane)"))
		return 2
	}
	out, err := h.Call(L.Context(), creator+"."+method, object{"session_id": sid, "block_id": bid, "args": args})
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

// luaSet is rex.set(key, value). atlantis knows resume.*; another key is
// let be with a warning (it may be one of Rex's).
func (c *Config) luaSet(L *lua.LState) int {
	key := L.CheckString(1)
	if !c.loading() {
		L.RaiseError("rex.set works while the file loads, not in an action")
	}
	if key != "resume" && !strings.HasPrefix(key, "resume.") {
		c.warn("setting: %s: atlantis doesn't have this setting, so it is ignored", key)
		return 0
	}
	v, err := settingValue(L.Get(2), 0)
	if err != nil {
		c.warn("setting: %s: %v", key, err)
		return 0
	}
	c.Settings = append(c.Settings, Setting{Key: key, Value: v, Source: c.where()})
	return 0
}

// settingValue: a Lua value for a setting. Unlike fromLua, a table may mix
// a list part and keys ({ "keep", values = 1 }).
func settingValue(v lua.LValue, depth int) (any, error) {
	t, ok := v.(*lua.LTable)
	if !ok {
		return fromLua(v)
	}
	if depth > 16 {
		return nil, errors.New("table nested too deeply")
	}
	n, count := t.Len(), 0
	t.ForEach(func(lua.LValue, lua.LValue) { count++ })
	if n == count {
		out := make([]any, 0, n)
		for i := 1; i <= n; i++ {
			e, err := settingValue(t.RawGetInt(i), depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
		return out, nil
	}
	out := object{}
	var err error
	t.ForEach(func(k, e lua.LValue) {
		if err != nil {
			return
		}
		var key string
		switch x := k.(type) {
		case lua.LString:
			key = string(x)
		case lua.LNumber:
			key = x.String()
		default:
			err = errors.New("table keys must be strings or numbers")
			return
		}
		out[key], err = settingValue(e, depth+1)
	})
	return out, err
}

func (c *Config) luaLog(L *lua.LState) int {
	var parts []string
	for i := 1; i <= L.GetTop(); i++ {
		parts = append(parts, L.Get(i).String())
	}
	logf := c.logf
	if c.host != nil {
		logf = c.host.Logf
	}
	if logf != nil {
		logf("lua: %s", strings.Join(parts, " "))
	}
	return 0
}

// toLua converts JSON-shaped values.
func toLua(L *lua.LState, v any) lua.LValue {
	switch x := v.(type) {
	case nil:
		return lua.LNil
	case bool:
		return lua.LBool(x)
	case float64:
		return lua.LNumber(x)
	case int:
		return lua.LNumber(x)
	case int64:
		return lua.LNumber(x)
	case uint64:
		return lua.LNumber(x)
	case string:
		return lua.LString(x)
	case []any:
		t := L.CreateTable(len(x), 0)
		for _, e := range x {
			t.Append(toLua(L, e))
		}
		return t
	case []string:
		t := L.CreateTable(len(x), 0)
		for _, e := range x {
			t.Append(lua.LString(e))
		}
		return t
	case map[string]any:
		t := L.CreateTable(0, len(x))
		for k, e := range x {
			t.RawSetString(k, toLua(L, e))
		}
		return t
	default:
		// Anything else (typed structs) goes through its JSON shape.
		if j, err := jsonShape(x); err == nil {
			return toLua(L, j)
		}
		return lua.LString(fmt.Sprint(x))
	}
}

// fromLua converts to JSON-shaped values: a table with keys 1..n is an
// array, any other table an object.
func fromLua(v lua.LValue) (any, error) {
	return fromLuaDepth(v, 0)
}

func fromLuaDepth(v lua.LValue, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("table nested too deeply")
	}
	switch x := v.(type) {
	case *lua.LNilType:
		return nil, nil
	case lua.LBool:
		return bool(x), nil
	case lua.LNumber:
		return float64(x), nil
	case lua.LString:
		return string(x), nil
	case *lua.LTable:
		n := x.Len()
		count := 0
		x.ForEach(func(lua.LValue, lua.LValue) { count++ })
		if n > 0 && count == n {
			out := make([]any, 0, n)
			for i := 1; i <= n; i++ {
				e, err := fromLuaDepth(x.RawGetInt(i), depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, e)
			}
			return out, nil
		}
		out := object{}
		var err error
		x.ForEach(func(k, e lua.LValue) {
			if err != nil {
				return
			}
			ks, ok := k.(lua.LString)
			if !ok {
				err = errors.New("table keys must be strings, or 1..n for a list")
				return
			}
			out[string(ks)], err = fromLuaDepth(e, depth+1)
		})
		return out, err
	}
	return nil, fmt.Errorf("a %s can't be sent", v.Type())
}

// Merge builds the keymap: layers apply in order, each one's removals
// before its bindings; later bindings come first in the result, since a
// client takes the first match.
func Merge(layers []any) (bindings, modes []any) {
	type entry = object
	var all []entry
	modeSet := map[string]object{}
	for _, l := range layers {
		layer, _ := l.(object)
		name, _ := layer["name"].(string)
		for _, m := range list(layer["modes"]) {
			mo, _ := m.(object)
			if n, _ := mo["name"].(string); n != "" {
				modeSet[n] = object{"name": n, "exclusive": mo["exclusive"] == true}
			}
		}
		for _, r := range list(layer["removals"]) {
			ro, _ := r.(object)
			keys := list(ro["keys"])
			mode, _ := ro["mode"].(string)
			action, _ := ro["action"].(string)
			all = slices.DeleteFunc(all, func(b entry) bool {
				bm, _ := b["mode"].(string)
				return bm == mode && sameKeys(list(b["keys"]), keys) && (action == "" || b["action"] == action)
			})
		}
		for _, b := range list(layer["bindings"]) {
			bo, _ := b.(object)
			keys := list(bo["keys"])
			action, _ := bo["action"].(string)
			if len(keys) == 0 || action == "" {
				continue
			}
			e := entry{"keys": keys, "action": action, "source": name}
			for _, f := range []string{"args", "mode"} {
				if v, ok := bo[f]; ok && v != nil {
					e[f] = v
				}
			}
			if m, _ := bo["mode"].(string); m != "" && modeSet[m] == nil {
				modeSet[m] = object{"name": m, "exclusive": false}
			}
			all = append(all, e)
		}
	}
	slices.Reverse(all)
	bindings = make([]any, len(all))
	for i, e := range all {
		bindings[i] = e
	}
	names := make([]string, 0, len(modeSet))
	for n := range modeSet {
		names = append(names, n)
	}
	sort.Strings(names)
	modes = []any{}
	for _, n := range names {
		modes = append(modes, modeSet[n])
	}
	return bindings, modes
}

func list(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	}
	return nil
}

func sameKeys(a, b []any) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Layer is the configuration's own keymap layer.
func (c *Config) Layer() object {
	name := "init.lua"
	if c != nil && c.Path != "" {
		name = filepath.Base(c.Path)
	}
	if c == nil {
		return object{"name": name}
	}
	return object{"name": name, "bindings": c.Bindings, "removals": c.Removals, "modes": c.Modes}
}
