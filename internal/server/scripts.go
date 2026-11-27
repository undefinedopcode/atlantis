package server

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/undefinedopcode/atlantis/internal/config"
	"github.com/undefinedopcode/atlantis/internal/term"
)

// A client's own Lua scripts (client.set_script; config.Script): key
// handlers run on client.key. Both are served in the connection's request
// loop without the server's lock, so a client's keys and requests stay in
// order while a handler runs (and may call the server).

func init() { config.ValidKey = term.KnownKey }

// scriptMethod serves client.set_script, and client.key when the client has
// scripts; false: serve it as usual.
func (s *Server) scriptMethod(ctx context.Context, c *client, conn *websocket.Conn, id, method string, a object) bool {
	switch method {
	case "client.set_script":
	case "client.key":
		s.mu.Lock()
		script := c.script
		s.mu.Unlock()
		if script == nil {
			return false
		}
		handled, err := s.scriptKey(ctx, c, script, a)
		if err == nil && !handled {
			return false // to the terminal
		}
		s.respondScript(c, conn, id, method, object{"handled": true}, err)
		return true
	default:
		return false
	}
	result, err := s.setScript(ctx, c, a)
	s.respondScript(c, conn, id, method, result, err)
	return true
}

func (s *Server) respondScript(c *client, conn *websocket.Conn, id, method string, result any, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.conn == conn && !s.closed {
		s.respondLocked(c, conn, id, method, c.seq, result, err)
	}
}

func (s *Server) setScript(ctx context.Context, c *client, a object) (any, error) {
	v, present := a["scripts"]
	if !present {
		return nil, bad("scripts is required")
	}
	list, isList := v.([]any)
	if !isList && v != nil {
		return nil, bad("scripts must be an array")
	}
	var sources []config.ScriptSource
	for _, x := range list {
		o, isObj := x.(map[string]any)
		if !isObj {
			return nil, bad("each script must be an object")
		}
		src, ok := o["source"].(string)
		if !ok {
			return nil, bad("each script needs its source")
		}
		name, _ := o["name"].(string)
		sources = append(sources, config.ScriptSource{Name: name, Source: src})
	}
	var script *config.Script
	if len(sources) > 0 {
		var err error
		if script, err = config.LoadScript(ctx, sources, s.opts.Logf); err != nil {
			return nil, bad(err.Error()) // the scripts before stay
		}
	}
	s.mu.Lock()
	if s.closed || ctx.Err() != nil {
		s.mu.Unlock()
		if script != nil {
			script.Close()
		}
		return nil, &apiError{"client_unavailable", "the client went"}
	}
	old := c.script
	c.script = script
	s.mu.Unlock()
	if old != nil {
		go old.Close() // once a handler running in it ends
	}
	out := object{}
	if script != nil && len(script.Interests) > 0 {
		out["bindings"] = script.Interests
	}
	if script != nil && len(script.Diagnostics) > 0 {
		out["diagnostics"] = script.Diagnostics
	}
	return out, nil
}

// scriptKey runs the client's handlers for a key: true if one consumed it.
func (s *Server) scriptKey(ctx context.Context, c *client, script *config.Script, a object) (bool, error) {
	key, _ := a["key"].(map[string]any)
	if key == nil || str(key, "action") == "release" {
		return false, nil
	}
	var prefix []string
	if p, present := a["prefix"]; present && p != nil {
		keys, err := config.CanonicalKeys(p)
		if err != nil {
			return false, bad("prefix: " + err.Error())
		}
		for _, k := range keys {
			prefix = append(prefix, k.(string))
		}
	}
	seqs := [][]string{append(append([]string{}, prefix...), logicalKey(key)), append(append([]string{}, prefix...), physicalKey(key))}
	if !script.Wants(seqs[0]) && !script.Wants(seqs[1]) {
		return false, nil
	}
	info := object{"client_id": c.id, "origin": "key"}
	for _, k := range []string{"session_id", "block_id"} {
		if v := str(a, k); v != "" {
			info[k] = v
		}
	}
	handled, err := script.Key(ctx, seqs, info, key, &keyHost{actionHost{s: s, c: c}})
	var ae *config.ActionError
	if errors.As(err, &ae) {
		return false, &apiError{"action_failed", ae.Msg}
	}
	return handled, err
}

// keyHost is the server to a key handler. client.perform would wait on the
// client, whose requests wait on the handler: refused.
type keyHost struct{ actionHost }

func (h *keyHost) Call(ctx context.Context, method string, payload object) (any, error) {
	if method == "client.perform" || method == "client.set_script" {
		return nil, &codedError{"bad_request", method + " can't be called from a key handler"}
	}
	return h.actionHost.Call(ctx, method, payload)
}

// dropScript ends a departed client's scripts (with the server locked).
func (c *client) dropScript() {
	if c.script != nil {
		go c.script.Close()
		c.script = nil
	}
}

// keyMods: the key's modifiers in binding order, with "+".
func keyMods(key object) string {
	have := map[string]bool{}
	for _, m := range strings.Split(str(key, "mods"), "+") {
		m = strings.ToLower(strings.TrimSpace(m))
		switch m {
		case "super", "cmd", "command", "meta":
			m = "cmd"
		case "control":
			m = "ctrl"
		case "option", "opt":
			m = "alt"
		}
		have[m] = true
	}
	out := ""
	for _, m := range []string{"ctrl", "alt", "shift", "cmd"} {
		if have[m] {
			out += m + "+"
		}
	}
	return out
}

// logicalKey spells a key event as a binding names it by its character
// or name: "ctrl+n", "cmd+left".
func logicalKey(key object) string {
	name := str(key, "key")
	printable := func(s string) bool {
		r, n := utf8.DecodeRuneInString(s)
		return n == len(s) && r > ' ' && r != 0x7f && r != utf8.RuneError
	}
	if cp, _ := key["unshifted_codepoint"].(float64); cp > ' ' && printable(string(rune(int(cp)))) {
		name = string(rune(int(cp)))
	} else if strings.HasPrefix(name, "key_") || strings.HasPrefix(name, "arrow_") || strings.HasPrefix(name, "digit_") {
		_, name, _ = strings.Cut(name, "_")
	} else if spelled, ok := keyNames[name]; ok {
		name = spelled
	} else if t := str(key, "text"); printable(t) {
		name = t
	}
	spec := keyMods(key) + name
	if k, err := config.CanonicalKey(spec); err == nil {
		return k
	}
	return spec
}

// keyNames: libghostty's names that bindings spell otherwise.
var keyNames = map[string]string{"escape": "esc", "page_up": "pageup", "page_down": "pagedown",
	"backquote": "`", "minus": "-", "equal": "=", "bracket_left": "[", "bracket_right": "]",
	"backslash": "\\", "semicolon": ";", "quote": "'", "comma": ",", "period": ".", "slash": "/"}

// physicalKey: as a binding names the key by its W3C code, "ctrl+[KeyN]".
func physicalKey(key object) string {
	parts := strings.Split(str(key, "key"), "_")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return keyMods(key) + "[" + strings.Join(parts, "") + "]"
}
