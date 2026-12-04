package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "init.lua")
}

func TestCanonicalKey(t *testing.T) {
	for in, want := range map[string]string{
		"Shift+Ctrl+N": "ctrl+shift+n", "cmd+alt+Escape": "alt+cmd+esc", "ctrl++": "ctrl++",
		"super+[KeyA]": "cmd+[KeyA]", "F5": "f5", "ctrl+arrow_up": "ctrl+up", " ": "space",
	} {
		if got, err := CanonicalKey(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "hyper+a", "page up", "[Key A]"} {
		if _, err := CanonicalKey(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

type host struct {
	calls   []string
	answers []map[string]any
	perf    []string
}

func (h *host) Call(_ context.Context, method string, p map[string]any) (any, error) {
	h.calls = append(h.calls, method)
	if method == "fail" {
		return nil, errors.New("no")
	}
	return map[string]any{"echo": p, "list": []any{1.0, "two"}}, nil
}
func (h *host) Perform(_ context.Context, a string, _ map[string]any) (any, error) {
	h.perf = append(h.perf, a)
	return "done", nil
}
func (h *host) Prompt(_ context.Context, p map[string]any) (map[string]any, error) {
	a := h.answers[0]
	h.answers = h.answers[1:]
	return a, nil
}
func (h *host) Logf(string, ...any) {}

func TestLoadAndRun(t *testing.T) {
	path := write(t, map[string]string{
		"helpers.lua": `return { greet = function(n) return 'hi ' .. n end }`,
		"init.lua": `
local h = require('helpers')
rex.mode('resize', {exclusive = true})
rex.host{label = 'Build', endpoints = {'build.example.ts.net'}}
rex.host{label = 'Bad'}
rex.action{name = 'hello', title = 'Hello', category = 'Test',
  args = {type = 'object', properties = {name = {type = 'string'}}},
  run = function(ctx, args)
    local r = rex.call('session.list', {x = 1})
    rex.client.queue('client.tab.new')
    return {greeting = h.greet(args.name or ctx.client_id), echoed = r.echo.x, second = r.list[2]}
  end}
rex.action{name = 'ask', title = 'Ask', run = function(ctx)
  local text, why = rex.ui.input{title = 'Name?'}
  if not text then return why end
  local id = rex.ui.pick{title = 'Pick', items = {{id = 'a'}, {id = 'b'}}}
  return text .. ':' .. id .. ':' .. rex.perform('client.copy')
end}
rex.action{name = 'boom', title = 'Boom', run = function() local r, err = rex.call('fail'); return {r = r, err = err} end}
rex.bind('ctrl+shift+H', 'hello', {name = 'x'})
rex.bind('resize/h>l', 'hello')
rex.bind('nope+q', 'hello')
rex.unbind('ctrl+shift+t')
rex.action{name = 'untitled', run = function() end}
`})
	c := Load(path, t.Logf)
	if c.Err != nil {
		t.Fatal(c.Err)
	}
	defer c.Close()
	if len(c.Actions) != 3 || c.Actions[0].Record["title"] != "Hello" || c.Actions[1].Record["title"] != "Ask" {
		t.Fatalf("actions %v", c.Actions)
	}
	if len(c.Hosts) != 1 || len(c.Diagnostics) != 3 {
		t.Fatalf("hosts %v diagnostics %v", c.Hosts, c.Diagnostics)
	}
	// As Rex: an action without a title is an error, and left out.
	if d := c.Diagnostics[2].(map[string]any); d["severity"] != "error" || d["message"] != `rex.action: field "title" is required` {
		t.Fatalf("untitled: %v", d)
	}
	if !strings.Contains(c.Diagnostics[1].(map[string]any)["message"].(string), "modifier") {
		t.Fatalf("diagnostics %v", c.Diagnostics)
	}
	want := []any{
		map[string]any{"keys": []any{"ctrl+shift+h"}, "action": "hello", "args": map[string]any{"name": "x"}},
		map[string]any{"keys": []any{"h", "l"}, "action": "hello", "mode": "resize"},
	}
	if !reflect.DeepEqual(c.Bindings, want) {
		t.Fatalf("bindings %#v", c.Bindings)
	}

	h := &host{}
	out, err := c.Run(context.Background(), "hello", map[string]any{"client_id": "client:1"}, nil, h)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out, map[string]any{"greeting": "hi client:1", "echoed": 1.0, "second": "two"}) {
		t.Fatalf("result %#v", out)
	}
	if !reflect.DeepEqual(h.calls, []string{"session.list"}) || !reflect.DeepEqual(h.perf, []string{"client.tab.new"}) {
		t.Fatalf("calls %v performs %v", h.calls, h.perf)
	}

	h = &host{answers: []map[string]any{{"text": "ann"}, {"ids": []any{"b"}}}}
	if out, err := c.Run(context.Background(), "ask", nil, nil, h); err != nil || out != "ann:b:done" {
		t.Fatalf("ask: %v %v", out, err)
	}
	h = &host{answers: []map[string]any{{"cancelled": true}}}
	if out, _ := c.Run(context.Background(), "ask", nil, nil, h); out != "cancelled" {
		t.Fatalf("cancelled: %v", out)
	}
	// As Rex: a failed call gives nil and why, not an error.
	if out, err := c.Run(context.Background(), "boom", nil, nil, &host{}); err != nil || fmt.Sprint(out) != "map[err:no]" {
		t.Fatalf("boom: %v %v", out, err)
	}
	if _, err := c.Run(context.Background(), "missing", nil, nil, h); err != ErrUnknownAction {
		t.Fatal(err)
	}

	// A change to a module changes the hash.
	before := c.Hash
	os.WriteFile(filepath.Join(filepath.Dir(path), "helpers.lua"), []byte(`return {greet = function() return '' end}`), 0o600)
	c2 := Load(path, t.Logf)
	defer c2.Close()
	if c2.Hash == before {
		t.Fatal("hash ignores modules")
	}
}

func TestLoadFailures(t *testing.T) {
	if c := Load(filepath.Join(t.TempDir(), "init.lua"), t.Logf); c.Err != nil || c.Exists {
		t.Fatalf("missing file: %+v", c)
	}
	if c := Load(write(t, map[string]string{"init.lua": "rex.bind("}), t.Logf); c.Err == nil {
		t.Fatal("syntax error loaded")
	}
	defer func(d time.Duration) { LoadTimeout = d }(LoadTimeout)
	LoadTimeout = 200 * time.Millisecond
	if c := Load(write(t, map[string]string{"init.lua": "while true do end"}), t.Logf); c.Err == nil {
		t.Fatal("endless loop loaded")
	}
}

func TestMerge(t *testing.T) {
	client := map[string]any{"name": "rexia", "bindings": []any{
		map[string]any{"keys": []any{"ctrl+shift+t"}, "action": "client.tab.new"},
		map[string]any{"keys": []any{"ctrl+shift+p"}, "action": "client.palette"},
		map[string]any{"keys": []any{"y"}, "action": "copy", "mode": "copy"},
	}, "modes": []any{map[string]any{"name": "copy", "exclusive": true}}}
	cfg := map[string]any{"name": "init.lua",
		"removals": []any{map[string]any{"keys": []any{"ctrl+shift+t"}}},
		"bindings": []any{map[string]any{"keys": []any{"ctrl+shift+p"}, "action": "mine"}}}
	b, m := Merge([]any{client, cfg})
	if len(b) != 3 || b[0].(map[string]any)["action"] != "mine" || b[0].(map[string]any)["source"] != "init.lua" {
		t.Fatalf("bindings %v", b)
	}
	for _, x := range b {
		if x.(map[string]any)["action"] == "client.tab.new" {
			t.Fatal("removal ignored")
		}
	}
	if len(m) != 1 || m[0].(map[string]any)["exclusive"] != true {
		t.Fatalf("modes %v", m)
	}
}

// rex.set's resume settings become trust rules, Lua tables and all.
func TestResumeSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "init.lua")
	os.WriteFile(path, []byte(`
rex.set("resume.trust.codex", false)
rex.set("resume.trust.claude.dir", { "~/code", "/srv/work" })
rex.set("resume.trust.claude.flags.--model", { "keep", values = 1 })
rex.set("resume.trust.nvim", {
  command = { "nvim", "-S", rex.match.under("~/.local/state/nvim/sessions") },
})
rex.set("resume.trust.lazygit", { command = { "lazygit" }, dir = "~/code" })
rex.set("resume.trust.bad", { command = { "x", rex.match.uuid }, flags = { ["--y"] = "keeep" } })
rex.set("font.size", 13)
rex.set("resume.trust.amp", { command = { { "amp", "ampcode" }, "threads", "continue", rex.match.uuid { prefix = "T-" } } })
rex.set("resume.trust.my", { command = { "my", rex.match.name }, flags = {}, except = "run" })
`), 0o644)
	c := Load(path, nil)
	if c.Err != nil {
		t.Fatal(c.Err)
	}
	var names []string
	for _, r := range c.Resume.List {
		names = append(names, r.Name)
	}
	if !reflect.DeepEqual(names, []string{"amp", "claude", "copilot", "crush", "gemini", "lazygit", "my", "nvim", "opencode", "pi", "vibe"}) {
		t.Fatalf("rules: %v", names)
	}
	if got := c.Resume.Rule("amp").CommandText(); got != "amp|ampcode threads continue T-<uuid>" {
		t.Fatalf("amp: %s", got)
	}
	if my := c.Resume.Rule("my"); my.CommandText() != "my <name>" || len(my.Except) != 1 {
		t.Fatalf("my: %+v", my)
	}
	claude := c.Resume.Rule("claude")
	if len(claude.Dirs) != 2 || claude.Changes[1] != "--model kept (init.lua:4)" {
		t.Fatalf("claude: %v %v", claude.Dirs, claude.Changes)
	}
	if got := c.Resume.Rule("nvim").CommandText(); got != "nvim -S <path under ~/.local/state/nvim/sessions>" {
		t.Fatalf("nvim: %s", got)
	}
	var msgs []string
	for _, d := range c.Diagnostics {
		msgs = append(msgs, d.(object)["source"].(string)+": "+d.(object)["message"].(string))
	}
	if len(msgs) != 2 || !strings.Contains(msgs[0], "init.lua:10: setting: font.size: atlantis doesn't have this setting") ||
		!strings.Contains(msgs[1], `init.lua:9: setting: resume.trust.bad: flags: "--y": unknown action "keeep"`) {
		t.Fatalf("diagnostics: %q", msgs)
	}
	// No file: the built-in rules.
	if c := Load(filepath.Join(t.TempDir(), "none.lua"), nil); len(c.Resume.List) != 8 {
		t.Fatalf("no file: %v", c.Resume.List)
	}
}

// The rest of Rex's API that configurations use: rex.session.* (the
// action's session filled in), rex.exec, rex.layout.horizontal/vertical,
// rex.json; and rex.call before any action runs.
func TestRexAPI(t *testing.T) {
	path := write(t, map[string]string{"init.lua": `
local early, why = rex.call('session.list')
rex.action{name = 'api', title = 'API', run = function(ctx)
  local view = rex.session.view{}
  local other = rex.session.view{session_id = 'session:other'}
  local r = rex.exec({'sh', '-c', 'cat; echo err >&2; exit 3'}, {stdin = 'in', cwd = '/', env = {X = 'y'}})
  local env = rex.exec({'sh', '-c', 'printf %s "$X"'}, {env = {X = 'y'}})
  local missing, mwhy = rex.exec({'no-such-program-atlantis'})
  local slow = rex.exec({'sleep', '5'}, {timeout = 0.1})
  local b = rex.layout.block{flavor = 'f', options = {}}
  return {view = view.echo.session_id, other = other.echo.session_id, code = r.code, ok = r.ok, out = r.stdout, err = r.stderr,
          env = env.stdout, missing = missing == nil and mwhy ~= nil, slow = slow.timed_out, sig = slow.signal,
          h = rex.layout.horizontal(0.3, b, b).split.direction, v = rex.layout.vertical(0.5, b, b).split.ratio,
          json = rex.json.encode({a = {1, 2}}), dec = rex.json.decode('{"x":[1,true]}').x[2],
          early = early == nil and why}
end}
`})
	c := Load(path, t.Logf)
	if c.Err != nil {
		t.Fatal(c.Err)
	}
	defer c.Close()
	out, err := c.Run(context.Background(), "api", map[string]any{"session_id": "session:mine"}, nil, &host{})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(out)
	want := `{"code":3,"dec":true,"early":"rex.call works only while an action runs","env":"y","err":"err\n","h":"horizontal",` +
		`"json":"{\"a\":[1,2]}","missing":true,"ok":false,"other":"session:other","out":"in","sig":"SIGTERM","slow":true,"v":0.5,"view":"session:mine"}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
