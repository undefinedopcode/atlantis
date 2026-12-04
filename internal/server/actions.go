package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/pkg/config"
	"github.com/undefinedopcode/atlantis/pkg/model"
	"github.com/undefinedopcode/atlantis/pkg/resume"
)

// Keymaps and actions.
//
// A client declares its own actions and default bindings in client.keymap;
// the server merges them with the configuration's (init.lua) and the
// client's overrides, in that order, later layers first in the result.
//
// client.action runs one of the server's actions: a configured (Lua) one,
// or a block action (any method of a block type, as Rex has them: on the
// target block, its arguments checked against the method's schema). It runs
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

// Block actions, as Rex lists them in client.keymap: every method of every
// block type the server has, kind "block", in name order. Most are API
// methods, with their description and arguments; the two a person runs
// (from a palette or a key) have a title and a category, and no arguments.
var paletteBlockActions = map[string]object{
	terminalCreator + ".clear": {"title": "Clear Terminal", "category": "Pane",
		"description": "Clear the screen and the scrollback; the line being typed stays.",
		"keywords":    "terminal clear screen scrollback erase cmd+k ctrl+l"},
	terminalCreator + ".reset": {"title": "Reset Terminal", "category": "Pane",
		"description": "Put the terminal back as it started, with the screen and scrollback cleared.",
		"keywords":    "terminal reset clear scrollback emulator ris"},
}

// blockActionList: the block actions client.keymap lists.
func (s *Server) blockActionList() []any {
	var out []any
	types, _ := help()["block_types"].([]any)
	for _, t := range types {
		to, _ := t.(map[string]any)
		if str(to, "creator") == fsCreator && s.opts.NoFS {
			continue
		}
		ms, _ := to["methods"].([]any)
		for _, m := range ms {
			mo, _ := m.(map[string]any)
			inv, _ := mo["invoke"].(map[string]any)
			name, _ := inv["method"].(string)
			if name == "" {
				continue
			}
			a := object{"name": name, "kind": "block"}
			if p, ok := paletteBlockActions[name]; ok {
				for k, v := range p {
					a[k] = v
				}
			} else {
				if d := str(mo, "description"); d != "" {
					a["description"] = d
				}
				if sc, ok := mo["args_schema"]; ok {
					a["args"] = sc
				}
			}
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return str(asObj(out[i]), "name") < str(asObj(out[j]), "name") })
	return out
}

// blockAction: the creator and method a block action names
// ("com.superlogical.terminal.clear": the terminal's clear), if the server
// has it.
func (s *Server) blockAction(name string) (creator, method string, ok bool) {
	schemasOnce.Do(loadSchemas)
	if _, known := blockSchemas[name]; !known {
		return "", "", false
	}
	i := strings.LastIndexByte(name, '.')
	creator, method = name[:i], name[i+1:]
	if creator == fsCreator && s.opts.NoFS {
		return "", "", false
	}
	return creator, method, true
}

// noActionMessage: why client.action can't run name, in Rex's words.
func (s *Server) noActionMessage(name string) string {
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return fmt.Sprintf("the configuration file defines no action %q", name)
	}
	creator, method := name[:i], name[i+1:]
	for _, c := range s.creatorEntries() {
		if c["name"] == creator {
			return fmt.Sprintf("block type %q has no action or method named %q", creator, method)
		}
	}
	return fmt.Sprintf("the server cannot perform %q because no block type is named %q (client actions are performed by the client)", name, creator)
}

// serveAsync answers a request from its own goroutine (or the client's
// action lane), with the seq it had when it arrived.
func (s *Server) serveAsync(ctx context.Context, c *client, conn *websocket.Conn, lane chan func(), id, method string, args object, orderedAfter string) {
	s.mu.Lock()
	seq := c.seq
	s.mu.Unlock()
	run := func() {
		result, err := s.asyncMethod(ctx, c, method, args)
		if r, ok := result.(object); ok && err == nil && method == "client.action" && orderedAfter != "" {
			r["ordered_after"] = orderedAfter
		}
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
		return nil, bad("client action request: action is required")
	}
	// As Rex: key, palette or api; script only from rex.invoke; anything
	// else counts as api.
	origin := str(a, "origin")
	switch origin {
	case "key", "palette", "menu", "mouse":
	case "script":
		return nil, bad(`client action request: origin "script" is reserved for actions called with rex.invoke`)
	default:
		origin = "api"
	}
	args := object{}
	if v, ok := a["args"]; ok && v != nil {
		o, isObj := v.(map[string]any)
		if !isObj {
			return nil, bad("client action request: args must be a JSON object")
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
	if creator, method, ok := s.blockAction(name); ok {
		defer s.mu.Unlock()
		if v == nil {
			return nil, bad(fmt.Sprintf("client action request: session_id is required for block action %q", name))
		}
		if b == nil {
			return nil, bad(name + " needs a block")
		}
		if b.Creator != creator {
			return nil, &apiError{"conflict", fmt.Sprintf("action %q is for %s blocks, but block %s is a %s block",
				name, creator, b.ID, b.Creator)}
		}
		if err := checkRevision(name, c.revision); err != nil {
			return nil, err
		}
		if err := checkValue(blockSchemas[name], map[string]any(args), "root"); err != nil {
			return nil, err
		}
		result, err := s.blockMethodLocked(c, v, b, method, args)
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
		return nil, &apiError{"not_found", s.noActionMessage(name)}
	}
	ctx, cancel := context.WithTimeout(ctx, maxPerformTimeout)
	defer cancel()
	host := &actionHost{s: s, c: c}
	result, err := cfg.Run(ctx, name, info, args, host)
	if err != nil {
		var ae *config.ActionError
		if errors.As(err, &ae) {
			return nil, &apiError{"internal", ae.Msg} // as Rex answers a Lua error
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, &apiError{"cancelled", "the action was cancelled"}
		}
		return nil, err
	}
	// client_actions is required: what the action queued with
	// rex.client.queue, for the caller to perform, as Rex gives it.
	queued := host.deferred
	if queued == nil {
		queued = []any{}
	}
	out := object{"client_actions": queued}
	if result != nil {
		out["result"] = result
	}
	return out, nil
}

// actionHost is the server as seen by a running action: as its client.
type actionHost struct {
	s        *Server
	c        *client
	deferred []any // a command line's queued client actions: {action, args}
}

// commandLine: the action runs for a command line, which performs nothing
// and shows nothing itself.
func (h *actionHost) commandLine() bool {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	return h.c.info["kind"] == "cli"
}

// Defer: every queued action goes back to the caller in client_actions, as
// Rex does; the caller performs them (an app itself, atlantis do on -C).
func (h *actionHost) Defer(action string, args object) bool {
	q := object{"action": action}
	if len(args) > 0 {
		q["args"] = args
	}
	h.deferred = append(h.deferred, q)
	return true
}

type codedError struct{ code, msg string }

func (e *codedError) Error() string { return e.msg }
func (e *codedError) Code() string  { return e.code }

func (h *actionHost) Call(ctx context.Context, method string, payload object) (any, error) {
	if _, _, block := h.s.blockAction(str(payload, "action")); method == "client.action" && !block {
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
	if h.commandLine() {
		return nil, &codedError{"not_supported", "rex.perform needs an app to perform " + action +
			": run from a command line, queue it with rex.client.queue (atlantis do performs it on -C)"}
	}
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
	var out object
	var err error
	if h.commandLine() {
		// As Rex: every app connected shows it; the first answer counts.
		out, err = h.s.promptApps(ctx, p)
	} else {
		out, err = h.s.prompt(ctx, h.c, p)
	}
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
	payload["call_id"] = id
	// Never dropped as too large (event_dropped): the call fails instead, as
	// on Rex.
	if data, err := json.Marshal(object{"type": "event", "seq": c.seq + 1, "payload": object{"type": event, "payload": payload}}); err != nil || len(data) > maxMessage {
		body, _ := json.Marshal(payload)
		return "", nil, nil, &apiError{"too_large", fmt.Sprintf("the event is too large for one control message: %d bytes, limit is %d",
			len(body), maxMessage-(len(data)-len(body)))}
	}
	call := &pendingCall{owner: c, reply: make(chan callReply, 1)}
	s.calls[id] = call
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

// performOn asks target to run one of its actions, and tells clients
// listening to everything how it went (client_performed).
func (s *Server) performOn(ctx context.Context, requester, target *client, p object, limit time.Duration) (any, error) {
	result, err := s.performCall(ctx, requester, target, p, limit)
	s.mu.Lock()
	s.performedLocked(requester, target, str(p, "action"), err)
	s.mu.Unlock()
	return result, err
}

// performedLocked: client_performed, as Rex sends it: who performed what
// for whom, and the outcome (performed, refused, timeout or failed) with
// the error, if any.
func (s *Server) performedLocked(requester, target *client, action string, err error) {
	ev := object{"client_id": target.id, "action": action, "requester": requesterView(requester), "outcome": "performed"}
	if err != nil {
		code, msg := errorCode(err)
		switch code {
		case "refused", "not_supported":
			ev["outcome"] = "refused"
		case "timeout":
			ev["outcome"] = "timeout"
		default:
			ev["outcome"] = "failed"
		}
		ev["error"] = object{"code": code, "message": msg}
	}
	s.clientEventLocked("client_performed", ev)
}

func requesterView(c *client) object {
	return object{"client_id": c.id, "info": c.info, "principal": principalView(c)}
}

// clientName: a client as Rex's messages name it: its label, else its name.
func clientName(c *client) string {
	for _, k := range []string{"label", "name"} {
		if n, _ := c.info[k].(string); n != "" {
			return n
		}
	}
	return c.id
}

func (s *Server) performCall(ctx context.Context, requester, target *client, p object, limit time.Duration) (any, error) {
	action := str(p, "action")
	s.mu.Lock()
	if target.actions != nil && !target.actions[action] {
		s.mu.Unlock()
		return nil, &apiError{"not_supported", fmt.Sprintf("%s does not offer %q", clientName(target), action)}
	}
	// Arguments as the action declared them, as Rex checks (none declared:
	// anything goes).
	if sc, ok := target.argSchemas[action]; ok {
		args, _ := p["args"].(map[string]any)
		if err := checkActionArgs(sc, args, ""); err != nil {
			s.mu.Unlock()
			return nil, bad(fmt.Sprintf("arguments for %q: %s", action, err))
		}
	}
	ev := object{"action": action, "origin": "api", "requester": requesterView(requester)}
	for _, f := range []string{"args", "origin", "session_id", "block_id"} {
		if v, ok := p[f]; ok && v != nil && v != "" {
			ev[f] = v
		}
	}
	id, call, gone, err := s.callLocked(target, "client_perform_requested", ev)
	s.mu.Unlock()
	if err != nil {
		if ae, ok := err.(*apiError); ok && ae.code == "too_large" {
			err = &apiError{ae.code, fmt.Sprintf("cannot ask %s to perform %q: %s", clientName(target), action, ae.msg)}
		}
		return nil, err
	}
	r := s.wait(ctx, id, call, gone, limit)
	if ae, ok := r.err.(*apiError); ok && ae.code == "timeout" {
		r.err = &apiError{ae.code, fmt.Sprintf("%s did not answer within %s", clientName(target), limit)}
	}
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

// promptApps asks every connected app that can show prompts at once; the
// first to answer gives the answer, and the others' prompts are ended.
func (s *Server) promptApps(ctx context.Context, p object) (object, error) {
	type asked struct {
		c    *client
		id   string
		call *pendingCall
		gone chan struct{}
	}
	var all []asked
	s.mu.Lock()
	for _, c := range s.clients {
		if c.conn == nil || c.info["kind"] == "cli" || c.revision < promptRevision {
			continue
		}
		id, call, gone, err := s.callLocked(c, "client_prompt_requested", object{"prompt": p})
		if err == nil {
			all = append(all, asked{c, id, call, gone})
		}
	}
	s.mu.Unlock()
	if len(all) == 0 {
		return nil, &apiError{"client_unavailable", "no app is connected to answer the prompt"}
	}
	ctx, cancel := context.WithTimeout(ctx, promptTimeout)
	defer cancel()
	answers := make(chan callReply, len(all))
	for _, a := range all {
		go func(a asked) {
			select {
			case r := <-a.call.reply:
				answers <- r
			case <-a.gone:
				answers <- callReply{err: &apiError{"client_unavailable", "the client disconnected"}}
			case <-ctx.Done():
			}
		}(a)
	}
	var r callReply
	waiting := len(all)
	for waiting > 0 {
		select {
		case r = <-answers:
			waiting--
		case <-ctx.Done():
			r = callReply{err: &apiError{"timeout", "no one answered the prompt in time"}}
			waiting = 0
		}
		if r.err == nil {
			break
		}
	}
	cancel()
	s.mu.Lock()
	for _, a := range all {
		if _, open := s.calls[a.id]; open {
			delete(s.calls, a.id)
			if a.c.conn != nil {
				s.sendLocked(a.c, "client_prompt_ended", object{"call_id": a.id})
			}
		}
	}
	s.mu.Unlock()
	if r.err != nil {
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
		c.argSchemas = map[string]map[string]any{}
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
				if sc, ok := o["args"].(map[string]any); ok {
					shown["args"] = sc
					c.argSchemas[n] = sc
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
			for _, act := range s.blockActionList() {
				actions = append(actions, act)
				known[str(asObj(act), "name")] = true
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

// storeResumeRulesLocked puts new trust rules in force. A terminal whose
// records they judge differently (trusted or not, why, or the command a
// restart runs) hears program_resume_changed with rules_changed, as Rex
// sends it; one whose records come out the same hears nothing.
func (s *Server) storeResumeRulesLocked(rules *resume.Rules) {
	type watched struct {
		session string
		block   *model.Block
		before  string
	}
	var ws []watched
	for _, v := range s.sessions {
		for _, b := range v.Blocks {
			if t := termOf(b); t != nil {
				ws = append(ws, watched{v.ID, b, s.resumeVerdicts(t)})
			}
		}
	}
	s.resumeRules.Store(rules)
	for _, w := range ws {
		s.dropUndetectedLocked(w.block)
		t := termOf(w.block)
		if s.resumeVerdicts(t) == w.before {
			continue
		}
		s.sessionEventLocked(w.session, "block_event", object{"block_id": w.block.ID, "creator_name": terminalCreator,
			"name": "program_resume_changed", "payload": object{"records": s.resumeRecords(t, 0, false), "reason": "rules_changed"}})
	}
}

// ReloadConfig reads the configuration again. A file that fails to load
// leaves the previous one in use.
func (s *Server) ReloadConfig() object {
	cfg := config.Load(s.opts.ConfigPath, s.opts.Logf)
	accountsErr := s.LoadAccounts()
	if err := s.LoadAuthorizedKeys(); err != nil {
		s.opts.Logf("authorized keys reload failed; previous keys retained: %v", err)
		if accountsErr == nil {
			accountsErr = err
		}
	}
	if err := s.LoadOIDCConfig(); err != nil {
		s.opts.Logf("OIDC reload failed; previous configuration retained: %v", err)
		if accountsErr == nil {
			accountsErr = err
		}
	}
	if err := s.LoadProxyConfig(); err != nil {
		s.opts.Logf("auth proxy reload failed; previous configuration retained: %v", err)
		if accountsErr == nil {
			accountsErr = err
		}
	}
	switch {
	case accountsErr != nil:
		s.opts.Logf("account policy reload failed; previous policy retained: %v", accountsErr)
	case s.AccountsActive():
		s.opts.Logf("account policy reloaded")
	}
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
		s.storeResumeRulesLocked(cfg.Resume)
		go old.Close() // once any action running in it ends
		diagnostics = append(diagnostics, cfg.Diagnostics...)
	}
	if accountsErr != nil {
		diagnostics = append(diagnostics, object{"severity": "error", "source": s.opts.AccountsPath, "message": accountsErr.Error()})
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
