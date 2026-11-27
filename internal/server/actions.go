package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/internal/config"
	"github.com/undefinedopcode/atlantis/internal/model"
	"github.com/undefinedopcode/atlantis/internal/resume"
)

// Keymaps and actions.
//
// A client declares its own actions and default bindings in client.keymap;
// the server merges them with the configuration's (init.lua) and the
// client's overrides, in that order, later layers first in the result.
//
// client.action runs one of the server's actions: a configured (Lua) one,
// or a block action (com.superlogical.terminal.clear / .reset). It runs
// apart from the client's other requests, in order with its other actions,
// so the client can answer prompts (client_prompt_requested) while it
// waits.
//
// client.perform asks a client to run one of its own actions
// (client_perform_requested); it answers with client.reply.

const (
	performTimeout    = 30 * time.Second
	maxPerformTimeout = 3660 * time.Second
	promptTimeout     = time.Hour
	// Prompts need API revision 17 (client_prompt_requested).
	promptRevision = 17
)

// asyncMethods run outside the request loop.
var asyncMethods = map[string]bool{"client.action": true, "client.perform": true, "server.config_reload": true}

// pendingCall waits for a client.reply.
type pendingCall struct {
	owner *client
	reply chan callReply
}

type callReply struct {
	result any
	err    error
}

// blockActions are the actions every terminal block has.
var blockActions = []object{
	{"name": terminalCreator + ".clear", "kind": "block", "title": "Clear Terminal", "category": "Terminal",
		"keywords": "clear screen scrollback"},
	{"name": terminalCreator + ".reset", "kind": "block", "title": "Reset Terminal", "category": "Terminal",
		"keywords": "reset terminal state"},
}

func isBlockAction(name string) bool {
	for _, a := range blockActions {
		if a["name"] == name {
			return true
		}
	}
	return false
}

// serveAsync answers a request from its own goroutine (or the client's
// action lane), with the seq it had when it arrived.
func (s *Server) serveAsync(ctx context.Context, c *client, conn *websocket.Conn, lane chan func(), id, method string, args object) {
	s.mu.Lock()
	seq := c.seq
	s.mu.Unlock()
	run := func() {
		result, err := s.asyncMethod(ctx, c, method, args)
		s.mu.Lock()
		defer s.mu.Unlock()
		if c.conn == conn && !s.closed {
			s.respondLocked(c, conn, id, method, seq, result, err)
		}
	}
	if method == "client.action" {
		select {
		case lane <- run:
		default:
			s.mu.Lock()
			s.respondLocked(c, conn, id, method, seq, nil, &apiError{"resource_exhausted", "too many actions waiting"})
			s.mu.Unlock()
		}
		return
	}
	go run()
}

func (s *Server) asyncMethod(ctx context.Context, c *client, method string, a object) (any, error) {
	switch method {
	case "client.action":
		return s.runAction(ctx, c, a)
	case "client.perform":
		return s.perform(ctx, c, a)
	case "server.config_reload":
		if !c.principal.Local() {
			return nil, &apiError{"forbidden", "reloading the configuration needs the local Unix socket"}
		}
		return s.ReloadConfig(), nil
	}
	return nil, &apiError{"method_not_found", "method not implemented: " + method}
}

// targetLocked resolves an action's session and block: the block given, or
// the session's focused one.
func (s *Server) targetLocked(a object) (*model.Session, *model.Block, error) {
	sid := str(a, "session_id")
	if sid == "" {
		if str(a, "block_id") != "" {
			return nil, nil, bad("block_id needs session_id")
		}
		return nil, nil, nil
	}
	v := s.session(sid)
	if v == nil {
		return nil, nil, &apiError{"session_not_found", "session not found"}
	}
	if bid := str(a, "block_id"); bid != "" {
		b := v.Blocks[bid]
		if b == nil {
			return nil, nil, missing("block not found")
		}
		return v, b, nil
	}
	if w := v.ActiveWindow(); w != nil {
		if b := v.Blocks[w.Focused]; b != nil {
			return v, b, nil
		}
	}
	return v, nil, nil
}

func (s *Server) runAction(ctx context.Context, c *client, a object) (any, error) {
	name := str(a, "action")
	if name == "" {
		return nil, bad("action is required")
	}
	origin := str(a, "origin")
	switch origin {
	case "":
		origin = "api"
	case "api", "key", "palette", "menu", "mouse":
	default:
		return nil, bad("origin must be api, key, palette, menu or mouse")
	}
	args := object{}
	if v, ok := a["args"]; ok && v != nil {
		o, isObj := v.(map[string]any)
		if !isObj {
			return nil, bad("args must be an object")
		}
		args = o
	}
	s.mu.Lock()
	c.lastActive = time.Now()
	v, b, err := s.targetLocked(a)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if isBlockAction(name) {
		defer s.mu.Unlock()
		if b == nil {
			return nil, bad(name + " needs a terminal block")
		}
		result, err := s.terminalMethod(c, v, b, strings.TrimPrefix(name, terminalCreator+"."), args)
		if err != nil {
			return nil, err
		}
		// As Rex replies: the block method's result, and no actions queued.
		out := object{"client_actions": []any{}}
		if result != nil {
			out["result"] = result
		}
		return out, nil
	}
	cfg := s.cfg
	info := object{"client_id": c.id, "origin": origin}
	if v != nil {
		info["session_id"] = v.ID
	}
	if b != nil {
		info["block_id"] = b.ID
	}
	s.mu.Unlock()
	if cfg.Find(name) == nil {
		return nil, &apiError{"not_found", "no action " + name}
	}
	ctx, cancel := context.WithTimeout(ctx, maxPerformTimeout)
	defer cancel()
	result, err := cfg.Run(ctx, name, info, args, &actionHost{s: s, c: c})
	if err != nil {
		var ae *config.ActionError
		if errors.As(err, &ae) {
			return nil, &apiError{"action_failed", ae.Msg}
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, &apiError{"cancelled", "the action was cancelled"}
		}
		return nil, err
	}
	// client_actions is required. atlantis performs actions queued with
	// rex.client.queue on the client itself once the action returns, so none
	// are left for the caller.
	out := object{"client_actions": []any{}}
	if result != nil {
		out["result"] = result
	}
	return out, nil
}

// actionHost is the server as seen by a running action: as its client.
type actionHost struct {
	s *Server
	c *client
}

type codedError struct{ code, msg string }

func (e *codedError) Error() string { return e.msg }
func (e *codedError) Code() string  { return e.code }

func (h *actionHost) Call(ctx context.Context, method string, payload object) (any, error) {
	if method == "client.action" && !isBlockAction(str(payload, "action")) {
		return nil, &codedError{"bad_request", "an action can't run another configured action through rex.call; call its function"}
	}
	err := checkRevision(method, h.c.revision)
	if err == nil {
		err = validateRequest(method, payload)
	}
	if err != nil {
		code, msg := errorCode(err)
		return nil, &codedError{code, msg}
	}
	var out any
	if asyncMethods[method] {
		out, err = h.s.asyncMethod(ctx, h.c, method, payload)
	} else {
		h.s.mu.Lock()
		out, err = h.s.dispatch(h.c, method, payload)
		h.s.mu.Unlock()
	}
	if err != nil {
		code, msg := errorCode(err)
		return nil, &codedError{code, msg}
	}
	return out, nil
}

func (h *actionHost) Perform(ctx context.Context, action string, args object) (any, error) {
	p := object{"action": action, "origin": "api"}
	if args != nil {
		p["args"] = args
	}
	out, err := h.s.performOn(ctx, h.c, h.c, p, performTimeout)
	if err != nil {
		code, msg := errorCode(err)
		return nil, &codedError{code, msg}
	}
	return out, nil
}

func (h *actionHost) Prompt(ctx context.Context, p object) (object, error) {
	out, err := h.s.prompt(ctx, h.c, p)
	if err != nil {
		code, msg := errorCode(err)
		return nil, &codedError{code, msg}
	}
	return out, nil
}

func (h *actionHost) Logf(format string, a ...any) { h.s.opts.Logf(format, a...) }

// callLocked registers a call to c and sends its event; wait gives the
// reply.
func (s *Server) callLocked(c *client, event string, payload object) (string, *pendingCall, chan struct{}, error) {
	if c.conn == nil {
		return "", nil, nil, &apiError{"client_unavailable", "the client is not connected"}
	}
	id := "call:" + uuid()
	call := &pendingCall{owner: c, reply: make(chan callReply, 1)}
	s.calls[id] = call
	payload["call_id"] = id
	s.sendLocked(c, event, payload)
	return id, call, c.done, nil
}

func (s *Server) wait(ctx context.Context, id string, call *pendingCall, gone chan struct{}, limit time.Duration) callReply {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	var r callReply
	select {
	case r = <-call.reply:
	case <-ctx.Done():
		r.err = &apiError{"cancelled", "the request was cancelled"}
	case <-gone:
		r.err = &apiError{"client_unavailable", "the client disconnected"}
	case <-timer.C:
		r.err = &apiError{"timeout", "the client did not reply in time"}
	}
	s.mu.Lock()
	delete(s.calls, id)
	s.mu.Unlock()
	return r
}

// performOn asks target to run one of its actions.
func (s *Server) performOn(ctx context.Context, requester, target *client, p object, limit time.Duration) (any, error) {
	action := str(p, "action")
	s.mu.Lock()
	if target.actions != nil && !target.actions[action] {
		s.mu.Unlock()
		return nil, &apiError{"not_supported", "the client has no action " + action}
	}
	ev := object{"action": action, "origin": "api",
		"requester": object{"client_id": requester.id, "info": requester.info}}
	for _, f := range []string{"args", "origin", "session_id", "block_id"} {
		if v, ok := p[f]; ok && v != nil && v != "" {
			ev[f] = v
		}
	}
	id, call, gone, err := s.callLocked(target, "client_perform_requested", ev)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	r := s.wait(ctx, id, call, gone, limit)
	return r.result, r.err
}

func (s *Server) perform(ctx context.Context, c *client, a object) (any, error) {
	if str(a, "action") == "" {
		return nil, bad("action is required")
	}
	if v, ok := a["args"]; ok && v != nil {
		if _, isObj := v.(map[string]any); !isObj {
			return nil, bad("args must be an object")
		}
	}
	limit := performTimeout
	if ms, ok := a["timeout_ms"].(float64); ok {
		if ms < 0 {
			return nil, bad("timeout_ms must not be negative")
		}
		if ms > 0 {
			limit = min(time.Duration(ms)*time.Millisecond, maxPerformTimeout)
		}
	}
	s.mu.Lock()
	var target *client
	if id := str(a, "client_id"); id != "" {
		for _, o := range s.clients {
			if o.id == id {
				target = o
			}
		}
		if target == nil {
			s.mu.Unlock()
			return nil, missing("client not found")
		}
	} else {
		// The connected client used most recently, other than the caller,
		// that declared actions (a UI, not a script).
		for _, o := range s.clients {
			if o != c && o.conn != nil && o.actions != nil && (target == nil || o.lastActive.After(target.lastActive)) {
				target = o
			}
		}
		if target == nil {
			s.mu.Unlock()
			return nil, &apiError{"client_unavailable", "no client is connected to perform it"}
		}
	}
	s.mu.Unlock()
	result, err := s.performOn(ctx, c, target, a, limit)
	if err != nil {
		return nil, err
	}
	out := object{"performed_by": target.id}
	if result != nil {
		out["result"] = result
	}
	return out, nil
}

// prompt asks the client and waits for its answer.
func (s *Server) prompt(ctx context.Context, c *client, p object) (object, error) {
	s.mu.Lock()
	if c.revision < promptRevision {
		s.mu.Unlock()
		return nil, &apiError{"not_supported", fmt.Sprintf("the client can't show prompts (API revision %d; prompts need %d)", c.revision, promptRevision)}
	}
	id, call, gone, err := s.callLocked(c, "client_prompt_requested", object{"prompt": p})
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	r := s.wait(ctx, id, call, gone, promptTimeout)
	if r.err != nil {
		s.mu.Lock()
		if c.conn != nil {
			s.sendLocked(c, "client_prompt_ended", object{"call_id": id})
		}
		s.mu.Unlock()
		return nil, r.err
	}
	answer, _ := r.result.(map[string]any)
	if answer == nil {
		return nil, &apiError{"bad_request", "a prompt's answer must be an object"}
	}
	return answer, nil
}

func (s *Server) replyLocked(c *client, a object) (any, error) {
	id := str(a, "call_id")
	_, hasResult := a["result"]
	e, hasError := a["error"].(map[string]any)
	if id == "" || hasResult == hasError {
		return nil, bad("call_id and exactly one of result or error are required")
	}
	call := s.calls[id]
	if call == nil || call.owner != c {
		return nil, missing("no call is waiting for that reply")
	}
	delete(s.calls, id)
	r := callReply{result: a["result"]}
	if hasError {
		code, msg := str(e, "code"), str(e, "message")
		if code == "" {
			code = "failed"
		}
		r = callReply{err: &apiError{code, msg}}
	}
	call.reply <- r
	return object{}, nil
}

// keymapLocked merges the client's layers with the configuration's.
func (s *Server) keymapLocked(c *client, a object) (any, error) {
	var layers []any
	for _, kind := range []string{"defaults", "overrides"} {
		v, ok := a[kind]
		if !ok || v == nil {
			continue
		}
		list, isList := v.([]any)
		if !isList {
			return nil, bad(kind + " must be an array")
		}
		for _, l := range list {
			layer, _ := l.(map[string]any)
			if str(layer, "name") == "" {
				return nil, bad("each keymap layer needs a name")
			}
			for _, group := range []string{"bindings", "removals"} {
				items, isList := layer[group].([]any)
				if layer[group] != nil && !isList {
					return nil, bad(group + " must be an array")
				}
				for _, it := range items {
					b, _ := it.(map[string]any)
					keys, isList := b["keys"].([]any)
					if b == nil || !isList || len(keys) == 0 {
						return nil, bad("each binding needs keys")
					}
					for _, k := range keys {
						if _, isStr := k.(string); !isStr {
							return nil, bad("keys must be strings")
						}
					}
					if group == "bindings" && str(b, "action") == "" {
						return nil, bad("each binding needs an action")
					}
				}
			}
		}
	}
	scope := str(a, "server_actions")
	switch scope {
	case "", "all", "configured", "none":
	default:
		return nil, bad("server_actions must be all, configured or none")
	}
	if v, ok := a["actions"]; ok {
		list, isList := v.([]any)
		if !isList && v != nil {
			return nil, bad("actions must be an array")
		}
		c.actions = map[string]bool{}
		c.actionList = []any{}
		for _, x := range list {
			o := asObj(x)
			if n := str(o, "name"); n != "" && !c.actions[n] {
				c.actions[n] = true
				// What client.list shows of it (rex client inspect, rex actions -C).
				shown := object{"name": n}
				for _, k := range []string{"title", "category", "kind", "description"} {
					if v := str(o, k); v != "" {
						shown[k] = v
					}
				}
				c.actionList = append(c.actionList, shown)
			}
		}
	}
	defaults, _ := a["defaults"].([]any)
	overrides, _ := a["overrides"].([]any)
	layers = append(layers, defaults...)
	layers = append(layers, s.cfg.Layer())
	if c.script != nil {
		layers = append(layers, c.script.Layer())
	}
	layers = append(layers, overrides...)
	bindings, modes := config.Merge(layers)

	known := map[string]bool{}
	actions := []any{}
	if scope != "none" {
		for _, act := range s.cfg.Actions {
			rec := object{}
			for k, v := range act.Record {
				rec[k] = v
			}
			actions = append(actions, rec)
			known[str(rec, "name")] = true
		}
		if scope != "configured" {
			for _, act := range blockActions {
				actions = append(actions, act)
				known[str(act, "name")] = true
			}
		}
	}
	for n := range c.actions {
		known[n] = true
	}
	diagnostics := []any{}
	if s.cfgErr != nil {
		diagnostics = append(diagnostics, object{"severity": "error", "source": s.cfg.Layer()["name"], "message": s.cfgErr.Error()})
	}
	diagnostics = append(diagnostics, s.cfg.Diagnostics...)
	if c.script != nil {
		diagnostics = append(diagnostics, c.script.Diagnostics...)
	}
	if c.actions != nil {
		for _, b := range s.cfg.Bindings {
			bo := asObj(b)
			if n := str(bo, "action"); !known[n] {
				d := object{"severity": "warning", "source": s.cfg.Layer()["name"], "action": n,
					"message": "unknown action " + n}
				if keys, ok := bo["keys"].([]any); ok {
					parts := make([]string, len(keys))
					for i, k := range keys {
						parts[i], _ = k.(string)
					}
					d["key"] = strings.Join(parts, " ")
				}
				diagnostics = append(diagnostics, d)
			}
		}
	}
	return object{"bindings": bindings, "modes": modes, "actions": actions, "diagnostics": diagnostics,
		"config": s.configInfoLocked()}, nil
}

func asObj(v any) object { o, _ := v.(map[string]any); return o }

func (s *Server) configInfoLocked() object {
	o := object{"hash": s.cfgHash, "generation": s.cfgGen, "path": s.cfg.Path, "exists": s.cfg.Exists,
		"instance_id": s.instanceID}
	if s.cfgErr != nil {
		o["error"] = s.cfgErr.Error() // the previous configuration is in use
	}
	return o
}

// LoadConfig reads the configuration the first time.
func (s *Server) LoadConfig() {
	cfg := config.Load(s.opts.ConfigPath, s.opts.Logf)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfgGen++
	s.cfgErr, s.cfgHash = cfg.Err, cfg.Hash
	if cfg.Err != nil {
		s.opts.Logf("config %s: %v", cfg.Path, cfg.Err)
		s.cfg = &config.Config{Path: cfg.Path, Exists: true}
		// No load has worked: nothing is trusted to resume until one does.
		s.resumeRules.Store(resume.IncompleteRules())
		return
	}
	s.cfg = cfg
	s.resumeRules.Store(cfg.Resume)
	s.hostsHash = s.hostsHashLocked()
}

// ReloadConfig reads the configuration again. A file that fails to load
// leaves the previous one in use.
func (s *Server) ReloadConfig() object {
	cfg := config.Load(s.opts.ConfigPath, s.opts.Logf)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfgGen++
	// A failed load still changes the hash, so clients fetch the keymap and
	// see why.
	s.cfgErr, s.cfgHash = cfg.Err, cfg.Hash
	diagnostics := []any{}
	if cfg.Err != nil {
		s.opts.Logf("config %s: %v (keeping the previous one)", cfg.Path, cfg.Err)
		diagnostics = append(diagnostics, object{"severity": "error", "source": cfg.Path, "message": cfg.Err.Error()})
	} else {
		old := s.cfg
		s.cfg = cfg
		s.resumeRules.Store(cfg.Resume)
		go old.Close() // once any action running in it ends
		diagnostics = append(diagnostics, cfg.Diagnostics...)
	}
	info := s.configInfoLocked()
	for _, c := range s.clients {
		if c.conn != nil {
			s.sendLocked(c, "keymap_changed", object{"hash": info["hash"], "generation": s.cfgGen})
		}
	}
	s.hostsChangedLocked()
	return object{"config": info, "generation": s.cfgGen, "hash": info["hash"], "diagnostics": diagnostics}
}
