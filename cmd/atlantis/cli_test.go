package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/server"
	"github.com/undefinedopcode/atlantis/pkg/client"
)

// testServer runs a server on a Unix socket of its own (a short path: they
// have a length limit), stopped by server.stop as the real one is.
type testServer struct {
	sock, state string
	srv         *server.Server
	stopped     chan struct{}
}

func startTestServer(t *testing.T, config string) *testServer {
	t.Helper()
	dir, err := os.MkdirTemp("", "atl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ts := &testServer{sock: filepath.Join(dir, "s"), state: filepath.Join(dir, "state"), stopped: make(chan struct{})}
	cfgPath := filepath.Join(dir, "init.lua")
	if config != "" {
		if err := os.WriteFile(cfgPath, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var hs *http.Server
	ts.srv = server.New(server.Options{Shell: "/bin/sh", ConfigPath: cfgPath, StateDir: ts.state, Persist: true,
		Logf: func(string, ...any) {},
		Stop: func() {
			ts.srv.Close()
			hs.Close()
			close(ts.stopped)
		}})
	ts.srv.LoadConfig()
	l, err := net.Listen("unix", ts.sock)
	if err != nil {
		t.Fatal(err)
	}
	hs = &http.Server{Handler: ts.srv.Handler(), ConnContext: identity.ConnContext}
	go hs.Serve(l)
	t.Cleanup(func() {
		select {
		case <-ts.stopped:
		default:
			ts.srv.Close()
			hs.Close()
		}
	})
	return ts
}

// run runs a command line against the server: its exit status and output.
func (ts *testServer) run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	args = append([]string{"-S", ts.sock}, args...)
	at := findCommand(args)
	if at < 0 {
		t.Fatalf("no command in %q", args)
	}
	var out, errOut bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	code := runCLIWith(ctx, args, at, &out, &errOut)
	return code, out.String(), errOut.String()
}

// ok runs a command that must succeed.
func (ts *testServer) ok(t *testing.T, args ...string) string {
	t.Helper()
	code, out, errOut := ts.run(t, args...)
	if code != 0 {
		t.Fatalf("%q: exit %d: %s%s", args, code, out, errOut)
	}
	return out
}

func (ts *testServer) jsonOf(t *testing.T, args ...string) map[string]any {
	t.Helper()
	var m map[string]any
	with := append([]string{}, args...)
	at := len(with)
	for i, a := range with {
		if a == "--" {
			at = i
			break
		}
	}
	with = append(with[:at], append([]string{"--json"}, args[at:]...)...)
	if err := json.Unmarshal([]byte(ts.ok(t, with...)), &m); err != nil {
		t.Fatalf("%q: %v", args, err)
	}
	return m
}

func (ts *testServer) labels(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, s := range list(ts.jsonOf(t, "ls"), "sessions") {
		out = append(out, str(s, "label"))
	}
	return out
}

func TestFindCommand(t *testing.T) {
	for _, c := range []struct {
		args []string
		want int
	}{
		{nil, -1}, {[]string{"--listen", ":1"}, -1}, {[]string{"ls"}, 0}, {[]string{"-S", "/x", "ls"}, 2},
		{[]string{"--timeout=1s", "server", "status"}, 1}, {[]string{"-v", "kill", "a"}, 1},
		{[]string{"--shell", "/bin/sh"}, -1}, {[]string{"nonsense"}, -1},
	} {
		if got := findCommand(c.args); got != c.want {
			t.Errorf("%q: %d, want %d", c.args, got, c.want)
		}
	}
}

func TestResolveSession(t *testing.T) {
	ss := []sessionRef{{ID: "session:aaaa1111-0000", Label: "work", Index: 1},
		{ID: "session:bbbb2222-0000", Label: "build", Index: 2},
		{ID: "session:aaaa3333-ffff", Label: "build", Index: 3}}
	for ref, want := range map[string]string{"work": "session:aaaa1111-0000", "2": "session:bbbb2222-0000",
		"bbbb": "session:bbbb2222-0000", "ffff": "session:aaaa3333-ffff", "session:aaaa1111-0000": "session:aaaa1111-0000",
		"aaaa1111-0000": "session:aaaa1111-0000"} {
		if s, err := resolveSession(ss, ref); err != nil || s.ID != want {
			t.Errorf("%q: %v %v", ref, s.ID, err)
		}
	}
	for _, ref := range []string{"build", "aaaa", "4", "zzz"} {
		if _, err := resolveSession(ss, ref); err == nil {
			t.Errorf("%q: found", ref)
		}
	}
	t.Setenv("REX_SESSION", "session:bbbb2222-0000")
	if s, err := resolveSession(ss, ""); err != nil || s.Label != "build" {
		t.Errorf("$REX_SESSION: %v %v", s, err)
	}
	t.Setenv("REX_SESSION", "")
	if _, err := resolveSession(ss, ""); err == nil {
		t.Error("no default among three")
	}
	if s, err := resolveSession(ss[:1], ""); err != nil || s.Label != "work" {
		t.Error("the only one")
	}
}

func TestShellJoin(t *testing.T) {
	for in, want := range map[string]string{
		"ls -l | less":     "ls -l | less",
		"echo\x00a b":      "echo 'a b'",
		"printf\x00it's":   `printf 'it'\''s'`,
		"env\x00A=1\x00-x": "env A=1 -x",
	} {
		if got := shellJoin(strings.Split(in, "\x00")); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestSessionCommands(t *testing.T) {
	t.Setenv("REX_SESSION", "")
	ts := startTestServer(t, "")
	if out := ts.ok(t, "ls"); out != "" {
		t.Fatalf("ls of nothing: %q", out)
	}
	ts.ok(t, "new", "work")
	created := ts.jsonOf(t, "new", "build box", "-c", "/tmp", "--window", "make", "--", "sleep", "300")
	buildID := str(created, "session_id")
	ts.ok(t, "session", "new") // named as Rex names one: "brisk-otter"
	labels := ts.labels(t)
	if len(labels) != 3 || strings.Join(labels[:2], ",") != "work,build box" ||
		!regexp.MustCompile(`^[a-z]+-[a-z]+$`).MatchString(labels[2]) {
		t.Fatalf("labels %s", strings.Join(labels, ","))
	}

	// Inspect: the window's label, the block.
	in := ts.jsonOf(t, "session", "inspect", "build box")
	windows, blocks := viewBlocks(asObject(in["view"]))
	if len(windows) != 1 || str(windows[0], "label") != "make" || len(blocks[str(windows[0], "window_id")]) != 1 {
		t.Fatalf("inspect: %v", in)
	}
	if out := ts.ok(t, "session", "inspect", shortID(buildID)); !strings.Contains(out, "build box") ||
		!strings.Contains(out, "(focused)") {
		t.Fatalf("inspect text: %s", out)
	}

	// Rename and move by position, label and id.
	ts.ok(t, "session", "rename", "3", "scratch")
	ts.ok(t, "session", "move", "scratch", "--index", "1")
	if got := strings.Join(ts.labels(t), ","); got != "scratch,work,build box" {
		t.Fatalf("after move --index: %s", got)
	}
	ts.ok(t, "session", "move", "work", "--after", shortID(buildID))
	if got := strings.Join(ts.labels(t), ","); got != "scratch,build box,work" {
		t.Fatalf("after move --after: %s", got)
	}
	ts.ok(t, "session", "move", "--before", "scratch", "work")
	ts.ok(t, "session", "move", "build box", "--index", "99")
	if got := strings.Join(ts.labels(t), ","); got != "work,scratch,build box" {
		t.Fatalf("after move --before, --index 99: %s", got)
	}
	// With $REX_SESSION, the session is the one this runs in.
	t.Setenv("REX_SESSION", buildID)
	ts.ok(t, "session", "rename", "builder")
	t.Setenv("REX_SESSION", "")
	if got := strings.Join(ts.labels(t), ","); got != "work,scratch,builder" {
		t.Fatalf("renamed by $REX_SESSION: %s", got)
	}

	// Mistakes: exit 2 for usage, 1 for what isn't there.
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"session", "inspect"}, 2}, {[]string{"session", "inspect", "nope"}, 1},
		{[]string{"session", "move", "work"}, 2}, {[]string{"session", "move", "work", "--index", "1", "--after", "2"}, 2},
		{[]string{"kill"}, 2}, {[]string{"session", "frobnicate"}, 2}, {[]string{"new", "a", "b"}, 2},
		{[]string{"new", "--shell", "none"}, 2},
	} {
		if code, out, errOut := ts.run(t, c.args...); code != c.code {
			t.Errorf("%q: exit %d, want %d: %s%s", c.args, code, c.code, out, errOut)
		}
	}

	// ls: quiet ids, then kill two at once (positions found first).
	ids := strings.Fields(ts.ok(t, "ls", "-q"))
	if len(ids) != 3 || len(ids[0]) != 8 {
		t.Fatalf("ls -q: %q", ids)
	}
	ts.ok(t, "kill", "1", "2")
	if got := strings.Join(ts.labels(t), ","); got != "builder" {
		t.Fatalf("after kill 1 2: %s", got)
	}
	if out := ts.ok(t, "ls", "--short=false"); !strings.Contains(out, buildID) {
		t.Fatalf("ls --short=false: %s", out)
	}
}

func TestServerCommands(t *testing.T) {
	ts := startTestServer(t, "rex.action{name = 'hello', title = 'Hello', run = function() return 'hi' end}\nrex.bind('ctrl+h', 'hello')\n")
	st := ts.jsonOf(t, "server", "status")
	if str(st, "server") != "atlantis" || asObject(st["config"])["exists"] != true {
		t.Fatalf("status %v", st)
	}
	if out := ts.ok(t, "version"); !strings.Contains(out, "server   atlantis-") {
		t.Fatalf("version: %s", out)
	}
	r := ts.jsonOf(t, "config", "reload")
	if asObject(r["config"])["exists"] != true {
		t.Fatalf("reload %v", r)
	}
	ts.ok(t, "new", "keep")

	// --if-idle: not with a session there.
	if code, _, errOut := ts.run(t, "server", "stop", "--if-idle"); code != 1 || !strings.Contains(errOut, "1 session") {
		t.Fatalf("stop --if-idle: %d %s", code, errOut)
	}
	// --discard: stopped, and nothing kept.
	ts.ok(t, "server", "stop", "--discard")
	select {
	case <-ts.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("not stopped")
	}
	if _, err := os.Stat(filepath.Join(ts.state, "sessions.json")); !os.IsNotExist(err) {
		t.Fatalf("sessions kept: %v", err)
	}
	// Nobody there: stop says so and succeeds; others fail.
	if code, _, errOut := ts.run(t, "server", "stop"); code != 0 || !strings.Contains(errOut, "no server running") {
		t.Fatalf("stop again: %d %s", code, errOut)
	}
	if code, _, errOut := ts.run(t, "ls"); code != 1 || !strings.Contains(errOut, "no server at unix://") {
		t.Fatalf("ls, no server: %d %s", code, errOut)
	}
	// --discard with nothing running removes the saved sessions itself.
	os.MkdirAll(ts.state, 0o700)
	os.WriteFile(filepath.Join(ts.state, "sessions.json"), []byte("{}"), 0o600)
	ts.ok(t, "server", "stop", "--discard", "--state-dir", ts.state)
	if _, err := os.Stat(filepath.Join(ts.state, "sessions.json")); !os.IsNotExist(err) {
		t.Fatalf("not discarded: %v", err)
	}
}

func TestStopKeepsSessions(t *testing.T) {
	ts := startTestServer(t, "")
	ts.ok(t, "new", "kept")
	ts.ok(t, "server", "stop")
	<-ts.stopped
	data, err := os.ReadFile(filepath.Join(ts.state, "sessions.json"))
	if err != nil || !strings.Contains(string(data), `"kept"`) {
		t.Fatalf("saved: %v %.200s", err, data)
	}
}

func TestConfigCheck(t *testing.T) {
	dir := t.TempDir()
	good, broken := filepath.Join(dir, "good.lua"), filepath.Join(dir, "broken.lua")
	os.WriteFile(good, []byte("rex.action{name = 'a', title = 'A', run = function() end}\nrex.bind('ctrl+shift+a', 'a')\n"), 0o600)
	os.WriteFile(broken, []byte("this is not lua\n"), 0o600)
	var out, errOut bytes.Buffer
	ctx := context.Background()
	if code := runCLIWith(ctx, []string{"config", "check", good}, 0, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "1 action(s), 1 binding(s)") || !strings.Contains(out.String(), "ctrl+shift+a") {
		t.Fatalf("good: %d %s %s", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := runCLIWith(ctx, []string{"config", "check", broken, "--json"}, 0, &out, &errOut); code != 1 ||
		!strings.Contains(out.String(), `"error"`) {
		t.Fatalf("broken: %d %s", code, out.String())
	}
	out.Reset()
	if code := runCLIWith(ctx, []string{"config", "check", filepath.Join(dir, "none.lua")}, 0, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "no file") {
		t.Fatalf("missing: %d %s", code, out.String())
	}

	// The accounts file beside it: who may use this account.
	me, _ := user.Current()
	os.WriteFile(filepath.Join(dir, "accounts.jsonc"), []byte(`{"version": 1, "accounts": {"*": {"principals": ["tailscale:*"]}, "`+
		me.Username+`": {"principals": ["anonymous", "peer:4242"]}}}`), 0o600)
	out.Reset()
	if code := runCLIWith(ctx, []string{"config", "check", good}, 0, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), me.Username+" may be used by: anonymous peer:4242") {
		t.Fatalf("accounts: %d %s", code, out.String())
	}
	os.WriteFile(filepath.Join(dir, "accounts.jsonc"), []byte(`{"version": 1, "accounts": {"*": {"principals": ["anonymous"]}}}`), 0o600)
	out.Reset()
	if code := runCLIWith(ctx, []string{"config", "check", good}, 0, &out, &errOut); code != 1 ||
		!strings.Contains(out.String(), `principal key "anonymous" is not allowed`) {
		t.Fatalf("broken accounts: %d %s", code, out.String())
	}
}

func TestKeyEvent(t *testing.T) {
	for spec, want := range map[string]string{
		"a":            `{"key":"key_a","text":"a","unshifted_codepoint":97}`,
		"A":            `{"consumed_mods":"shift","key":"key_a","mods":"shift","text":"A","unshifted_codepoint":97}`,
		"ctrl+c":       `{"key":"key_c","mods":"ctrl","unshifted_codepoint":99}`,
		"enter":        `{"key":"enter"}`,
		"esc":          `{"key":"escape"}`,
		"shift+tab":    `{"key":"tab","mods":"shift"}`,
		"f5":           `{"key":"f5"}`,
		"pageup":       `{"key":"page_up"}`,
		"!":            `{"consumed_mods":"shift","key":"digit_1","mods":"shift","text":"!","unshifted_codepoint":49}`,
		"ctrl+[":       `{"key":"bracket_left","mods":"ctrl","unshifted_codepoint":91}`,
		"space":        `{"key":"space","text":" ","unshifted_codepoint":32}`,
		"cmd+alt+left": `{"key":"arrow_left","mods":"alt+super"}`,
		"ctrl++":       `{"key":"equal","mods":"shift+ctrl","unshifted_codepoint":61}`,
	} {
		ev, err := keyEvent(spec)
		if err != nil {
			t.Errorf("%s: %v", spec, err)
			continue
		}
		if got, _ := json.Marshal(ev); string(got) != want {
			t.Errorf("%s: %s, want %s", spec, got, want)
		}
	}
	for _, bad := range []string{"hyper+a", "nosuchkey", "ctrl+"} {
		if _, err := keyEvent(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// waitScreen: a block's screen, once it shows want.
func (ts *testServer) waitScreen(t *testing.T, want string, args ...string) string {
	t.Helper()
	var out string
	for i := 0; i < 100; i++ {
		out = ts.ok(t, append([]string{"capture", "--trim"}, args...)...)
		if strings.Contains(out, want) {
			return out
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no %q on screen:\n%s", want, out)
	return ""
}

func TestWindowCommands(t *testing.T) {
	t.Setenv("REX_SESSION", "")
	t.Setenv("REX_BLOCK", "")
	ts := startTestServer(t, "")
	ts.ok(t, "new", "work", "--window", "one")
	ts.ok(t, "window", "new", "-s", "work", "two")
	ts.ok(t, "window", "new", "-s", "work", "three", "--focus=false")
	windows := func() string {
		var out []string
		for _, w := range list(ts.jsonOf(t, "window", "ls", "-s", "work"), "windows") {
			l := str(w, "label")
			if w["active"] == true {
				l += "*"
			}
			out = append(out, l)
		}
		return strings.Join(out, ",")
	}
	if got := windows(); got != "one,two*,three" {
		t.Fatalf("windows %s", got)
	}
	ts.ok(t, "window", "move", "-s", "work", "three", "--index", "1")
	ts.ok(t, "window", "move", "-s", "work", "one", "--after", "two")
	ts.ok(t, "window", "rename", "-s", "work", "2", "zwei")
	if got := windows(); got != "three,zwei*,one" {
		t.Fatalf("after move, rename: %s", got)
	}
	ts.ok(t, "window", "focus", "-s", "work", "next")
	ts.ok(t, "window", "focus", "-s", "work", "next") // wraps
	if got := windows(); got != "three*,zwei,one" {
		t.Fatalf("after focus next twice: %s", got)
	}
	ts.ok(t, "window", "focus", "-s", "work", "one")
	if code, _, _ := ts.run(t, "window", "focus", "-s", "work", "prev", "--wrap=false"); code != 0 {
		t.Fatal("focus prev")
	}
	if got := windows(); got != "three,zwei*,one" {
		t.Fatalf("after focus one, prev: %s", got)
	}
	in := ts.jsonOf(t, "window", "inspect", "-s", "work", "zwei")
	if str(asObject(in["window"]), "label") != "zwei" {
		t.Fatalf("inspect %v", in)
	}
	ts.ok(t, "window", "close", "-s", "work", "three", "one")
	if got := windows(); got != "zwei*" {
		t.Fatalf("after close: %s", got)
	}
	ts.ok(t, "new", "other")
	if all := list(ts.jsonOf(t, "window", "ls", "-A"), "windows"); len(all) != 2 {
		t.Fatalf("ls -A: %v", all)
	}
	// $REX_SESSION picks the session.
	t.Setenv("REX_SESSION", str(list(ts.jsonOf(t, "ls"), "sessions")[1], "session_id"))
	ts.ok(t, "window", "new", "second")
	if got := len(list(ts.jsonOf(t, "window", "ls"), "windows")); got != 2 {
		t.Fatalf("other's windows: %d", got)
	}
	// Closing the last window leaves the session, windowless, as Rex does.
	t.Setenv("REX_SESSION", "")
	ts.ok(t, "window", "close", "-s", "work", "zwei")
	if got := strings.Join(ts.labels(t), ","); got != "work,other" {
		t.Fatalf("sessions after closing the last window: %s", got)
	}
	if got := len(list(ts.jsonOf(t, "window", "ls", "-s", "work"), "windows")); got != 0 {
		t.Fatalf("windows left: %d", got)
	}
}

func TestBlockCommands(t *testing.T) {
	t.Setenv("REX_SESSION", "")
	t.Setenv("REX_BLOCK", "")
	ts := startTestServer(t, "")
	ts.ok(t, "new", "work", "--", "sh", "-c", "echo started; exec sh")
	ts.waitScreen(t, "started", "-s", "work")
	// send types text; send-key presses keys.
	ts.ok(t, "send", "-s", "work", "echo one two")
	ts.ok(t, "send-key", "-s", "work", "enter")
	ts.waitScreen(t, "\none two", "-s", "work")
	ts.ok(t, "block", "send-key", "-s", "work", "e", "c", "h", "o", "space", "H", "I", "enter")
	ts.waitScreen(t, "\nHI", "-s", "work")
	// Ctrl+C interrupts. (&&: after the interrupted sleep, bash 3.2 (macOS's
	// sh) goes on with a ; list, where newer shells drop it.)
	ts.ok(t, "send", "-s", "work", "sleep 100 && echo not-interrupted\n")
	time.Sleep(200 * time.Millisecond)
	ts.ok(t, "send-key", "-s", "work", "ctrl+c")
	ts.ok(t, "send", "-s", "work", "echo after\n")
	out := ts.waitScreen(t, "\nafter", "-s", "work")
	if strings.Contains(out, "\nnot-interrupted") {
		t.Fatalf("not interrupted:\n%s", out)
	}
	// A block by id, with no session given; html and vt formats.
	view := asObject(ts.jsonOf(t, "session", "inspect", "work")["view"])
	block := blockRefs(view, nil)[0].ID
	if out := ts.ok(t, "capture", "-b", shortID(block), "--format", "html"); !strings.Contains(out, "<") {
		t.Fatalf("html: %.100s", out)
	}
	if out := ts.ok(t, "capture", "-b", block, "--format", "vt"); !strings.Contains(out, "one two\r\n") {
		t.Fatalf("vt: %q", out)
	}
	// $REX_BLOCK is where this runs.
	ts.ok(t, "window", "new", "-s", "work", "two", "--", "sh", "-c", "echo in-two; exec sh")
	t.Setenv("REX_SESSION", str(view, "session_id"))
	t.Setenv("REX_BLOCK", block)
	if out := ts.ok(t, "capture", "--trim"); !strings.Contains(out, "started") || strings.Contains(out, "in-two") {
		t.Fatalf("capture where this runs:\n%s", out)
	}
	t.Setenv("REX_BLOCK", "")
	ts.waitScreen(t, "in-two", "-s", "work") // the active window's
	for _, c := range [][]string{{"send-key", "-s", "work"}, {"send-key", "-s", "work", "nosuchkey"},
		{"capture", "-s", "work", "--format", "pdf"}, {"send-key", "-s", "work", "a", "--action", "hold"}} {
		if code, _, _ := ts.run(t, c...); code != 2 {
			t.Errorf("%q: exit %d", c, code)
		}
	}
	if code, _, _ := ts.run(t, "capture", "-b", "nosuchblock"); code != 1 {
		t.Error("capture of no block")
	}
}

func TestClientCommands(t *testing.T) {
	ts := startTestServer(t, "rex.action{name = 'hello', title = 'Hello', run = function() return 'hi' end}\n"+
		"rex.bind('ctrl+shift+h', 'hello')\nrex.mode('resize', {exclusive = true})\nrex.bind('resize/h', 'hello', {n = 1})\n")
	ctx := context.Background()
	app, err := client.Dial(ctx, client.Endpoint{Socket: ts.sock}, client.Options{Name: "PuddleJumper", Kind: "app"})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if _, err := app.Call(ctx, "client.keymap", object{"actions": []any{
		object{"name": "client.tab.new", "kind": "client", "title": "New Tab", "category": "Tab"}}}); err != nil {
		t.Fatal(err)
	}
	ls := list(ts.jsonOf(t, "client", "ls"), "clients")
	if len(ls) != 1 || clientName(ls[0]) != "PuddleJumper" {
		t.Fatalf("client ls: %v", ls)
	}
	if all := list(ts.jsonOf(t, "client", "ls", "--all"), "clients"); len(all) != 2 {
		t.Fatalf("client ls --all: %v (finished command lines should be gone)", all)
	}
	if out := ts.ok(t, "client", "inspect", "PuddleJumper"); !strings.Contains(out, "client.tab.new") {
		t.Fatalf("client inspect: %s", out)
	}
	if out := ts.ok(t, "-C", shortID(app.ClientID()), "actions"); !strings.Contains(out, "New Tab") {
		t.Fatalf("actions -C: %s", out)
	}
	out := ts.ok(t, "actions")
	if !strings.Contains(out, "hello") || !strings.Contains(out, "ctrl+shift+h") ||
		!strings.Contains(out, "com.superlogical.terminal.clear") {
		t.Fatalf("actions: %s", out)
	}
	// keymap: as a client with defaults would get it.
	req := filepath.Join(t.TempDir(), "req.json")
	os.WriteFile(req, []byte(`{"defaults": [{"name": "pj", "bindings": [{"keys": ["ctrl+shift+t"], "action": "client.tab.new"}]}]}`), 0o600)
	out = ts.ok(t, "keymap", "--request", req)
	for _, want := range []string{"ctrl+shift+t", "client.tab.new", "resize", `{"n":1}`, "mode resize (exclusive)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("keymap lacks %q:\n%s", want, out)
		}
	}
	if code, _, _ := ts.run(t, "client", "inspect"); code != 2 {
		t.Error("inspect of nobody")
	}
	if code, _, _ := ts.run(t, "client", "inspect", "nobody"); code != 1 {
		t.Error("inspect of no such client")
	}
}

// runAsync runs a command until cancelled; its output once it has ended.
func (ts *testServer) runAsync(t *testing.T, args ...string) (stop func() (int, string)) {
	t.Helper()
	args = append([]string{"-S", ts.sock}, args...)
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut bytes.Buffer
	done := make(chan int)
	go func() { done <- runCLIWith(ctx, args, findCommand(args), &out, &errOut) }()
	return func() (int, string) {
		cancel()
		code := <-done
		return code, out.String() + errOut.String()
	}
}

func TestEventsAndWait(t *testing.T) {
	t.Setenv("REX_SESSION", "")
	t.Setenv("REX_BLOCK", "")
	ts := startTestServer(t, "")
	stop := ts.runAsync(t, "events", "--all")
	stopJSON := ts.runAsync(t, "events", "--json")
	time.Sleep(200 * time.Millisecond) // listening
	created := ts.jsonOf(t, "new", "job", "--", "sh", "-c", "sleep 0.3; exit 7")
	block := asSlice(asObject(list(created, "initial_windows")[0])["block_ids"])[0].(string)
	// wait: the program's status.
	code, out, _ := ts.run(t, "wait", shortID(block), "--json")
	if code != 7 || !strings.Contains(out, `"exit_code": 7`) {
		t.Fatalf("wait for a block: %d %s", code, out)
	}
	time.Sleep(200 * time.Millisecond)
	code, text := stop()
	if code != 0 {
		t.Fatalf("events ended with %d: %s", code, text)
	}
	for _, want := range []string{"session_created", "child_exited {\"block_id\":\"" + block + "\",\"exit_code\":7}",
		"block_closed"} {
		if !strings.Contains(text, want) {
			t.Fatalf("events lack %q:\n%s", want, text)
		}
	}
	_, ndjson := stopJSON()
	for _, line := range strings.Split(strings.TrimSpace(ndjson), "\n") {
		var m map[string]any
		// The event itself, as rex events --json prints it.
		if json.Unmarshal([]byte(line), &m) != nil || m["type"] == "event" || m["type"] == nil || m["seq"] != nil ||
			!strings.HasPrefix(line, `{"type":`) {
			t.Fatalf("events --json: %q", line)
		}
	}
	// Without --all, another session's terminal events aren't heard.
	if strings.Contains(ndjson, "child_exited") {
		t.Fatalf("events without --all heard a session's events:\n%s", ndjson)
	}

	// A window: until it closes. A session: until it ends. --for gives up.
	ts.ok(t, "new", "keep", "--window", "main")
	ts.ok(t, "window", "new", "-s", "keep", "extra")
	go func() {
		time.Sleep(300 * time.Millisecond)
		ts.run(t, "window", "close", "-s", "keep", "extra")
	}()
	if code, out, errOut := ts.run(t, "wait", "extra"); code != 0 {
		t.Fatalf("wait for a window: %d %s %s", code, out, errOut)
	}
	if code, _, errOut := ts.run(t, "wait", "keep", "--for", "200ms"); code != 1 || !strings.Contains(errOut, "still there") {
		t.Fatalf("wait --for: %d %s", code, errOut)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		ts.run(t, "kill", "keep")
	}()
	if code, _, _ := ts.run(t, "wait", "keep"); code != 0 {
		t.Fatalf("wait for a session: %d", code)
	}
	if code, _, _ := ts.run(t, "wait", "nothing"); code != 1 {
		t.Fatal("wait for nothing")
	}
}

func TestAPICommands(t *testing.T) {
	t.Setenv("REX_SESSION", "")
	ts := startTestServer(t, "")
	ts.ok(t, "new", "api")
	var listed map[string]any
	if err := json.Unmarshal([]byte(ts.ok(t, "api", "call", "session.list")), &listed); err != nil ||
		len(list(listed, "sessions")) != 1 {
		t.Fatalf("api call session.list: %v %v", listed, err)
	}
	// -s: the session's id added, and the connection attached.
	var view map[string]any
	json.Unmarshal([]byte(ts.ok(t, "api", "call", "-s", "api", "session.view")), &view)
	if str(view, "label") != "api" {
		t.Fatalf("api call -s: %v", view)
	}
	args := filepath.Join(t.TempDir(), "args.json")
	os.WriteFile(args, []byte(`{"label": "from file"}`), 0o600)
	ts.ok(t, "api", "call", "-s", "api", "session.set_label", "@"+args)
	if got := strings.Join(ts.labels(t), ","); got != "from file" {
		t.Fatalf("after set_label from a file: %s", got)
	}
	if code, _, errOut := ts.run(t, "api", "call", "no.such"); code != 1 || !strings.Contains(errOut, "method_not_found") {
		t.Fatalf("api call no.such: %d %s", code, errOut)
	}
	if code, _, _ := ts.run(t, "api", "call", "session.list", "[1]"); code != 2 {
		t.Fatal("ARGS not an object")
	}
	names := strings.Fields(ts.ok(t, "api", "list", "-q"))
	for _, want := range []string{"session.create", "server.stop", "help.all", "com.superlogical.terminal.format"} {
		if !slicesContains(names, want) {
			t.Fatalf("api list lacks %s", want)
		}
	}
	if out := ts.ok(t, "api", "describe", "format"); !strings.Contains(out, "com.superlogical.terminal.format") ||
		!strings.Contains(out, "unwrap") {
		t.Fatalf("api describe format: %s", out)
	}
	if out := ts.ok(t, "api", "describe", "server.stop"); !strings.Contains(out, "discard") || !strings.Contains(out, "Local callers only") {
		t.Fatalf("api describe server.stop: %s", out)
	}
	if code, _, errOut := ts.run(t, "api", "describe", "session.zoom"); code != 1 || !strings.Contains(errOut, "session.zoom_block") {
		t.Fatalf("describe a near miss: %d %s", code, errOut)
	}
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestServerStartPieces(t *testing.T) {
	args := []string{"--listen", "", "--socket=/run/x.sock", "-state-dir", "/var/x"}
	if flagValue(args, "socket", "d") != "/run/x.sock" || flagValue(args, "state-dir", "d") != "/var/x" ||
		flagValue(args, "listen", "d") != "" || flagValue(args, "config", "d") != "d" {
		t.Fatal("flagValue")
	}
	for in, want := range map[string]int64{"50MiB": 50 << 20, "10M": 10 << 20, "1G": 1 << 30, "4096": 4096, "2KB": 2000} {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("%s: %d %v", in, got, err)
		}
	}
	if _, err := parseSize("lots"); err == nil {
		t.Error("lots")
	}
	// logs: the last lines, then what is added.
	dir := t.TempDir()
	log := filepath.Join(dir, "server.log")
	os.WriteFile(log, []byte("one\ntwo\nthree\n"), 0o600)
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	c := &cli{out: &out, err: &out, ctx: ctx}
	done := make(chan struct{})
	go func() { showLog(c, log, 2, true); close(done) }()
	time.Sleep(100 * time.Millisecond)
	f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("four\n")
	f.Close()
	time.Sleep(400 * time.Millisecond)
	cancel()
	<-done
	if out.String() != "two\nthree\nfour\n" {
		t.Fatalf("logs -f: %q", out.String())
	}
	var code int
	var stdout, stderr bytes.Buffer
	code = runCLIWith(context.Background(), []string{"server", "logs", "--state-dir", dir, "-n", "1"}, 0, &stdout, &stderr)
	if code != 0 || stdout.String() != "four\n" {
		t.Fatalf("server logs -n 1: %d %q %q", code, stdout.String(), stderr.String())
	}
	if code := runCLIWith(context.Background(), []string{"server", "start", "stray"}, 0, &stdout, &stderr); code != 2 {
		t.Fatal("server start with an argument")
	}
}

func TestRunAndSplit(t *testing.T) {
	t.Setenv("REX_SESSION", "")
	t.Setenv("REX_BLOCK", "")
	ts := startTestServer(t, "")
	ts.ok(t, "new", "work")
	// run --wait: the program's status; --keep-open keeps its output.
	code, out, errOut := ts.run(t, "run", "--label", "job", "--keep-open", "--wait", "--", "sh", "-c", "echo done here; exit 5")
	if code != 5 || len(strings.TrimSpace(out)) != 8 {
		t.Fatalf("run --wait: %d %q %s", code, out, errOut)
	}
	if got := ts.waitScreen(t, "done here", "-b", "job"); got == "" {
		t.Fatal("run's output")
	}
	if labels := ts.ok(t, "window", "ls", "-q"); len(strings.Fields(labels)) != 2 {
		t.Fatalf("run made no window: %s", labels)
	}
	// split: beside the focused block, 30% for the new one, below.
	ts.ok(t, "split", "-w", "1", "--label", "side", "--split", "below", "--ratio", "30", "--focus=false")
	var blocks map[string]any
	json.Unmarshal([]byte(ts.ok(t, "block", "ls", "-w", "1", "--json")), &blocks)
	rows := list(blocks, "blocks")
	if len(rows) != 2 || str(rows[1], "label") != "side" || rows[0]["focused"] != true {
		t.Fatalf("after split: %v", rows)
	}
	view := ts.jsonOf(t, "window", "inspect", "1")
	data, _ := json.Marshal(view)
	if !strings.Contains(string(data), `"direction":"vertical"`) || !strings.Contains(string(data), `"ratio":0.7`) {
		t.Fatalf("split layout: %s", data)
	}
	if out := ts.ok(t, "block", "ls", "-A"); !strings.Contains(out, "work") || !strings.Contains(out, "side") {
		t.Fatalf("block ls -A: %s", out)
	}
	ts.ok(t, "block", "close", "side")
	if out := ts.ok(t, "block", "ls", "-w", "1", "-q"); len(strings.Fields(out)) != 1 {
		t.Fatalf("after block close: %s", out)
	}
	if code, _, _ := ts.run(t, "block", "close", "nothing"); code != 1 {
		t.Fatal("block close nothing")
	}
	if code, _, _ := ts.run(t, "run", "--split", "sideways", "--", "true"); code != 2 {
		t.Fatal("run --split sideways")
	}
	if code, _, _ := ts.run(t, "run"); code != 2 {
		t.Fatal("run nothing")
	}
}

func TestSkill(t *testing.T) {
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	os.MkdirAll(filepath.Join(h, ".claude"), 0o755)
	settings := filepath.Join(h, ".claude", "settings.json")
	original := "{\n  \"zeta\": 1,\n  \"hooks\": {\"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"echo hi\"}]}]},\n  \"alpha\": [1.50, true]\n}\n"
	os.WriteFile(settings, []byte(original), 0o600)
	run := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := runCLIWith(context.Background(), args, findCommand(args), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	if code, out := run("skill", "setup", "--dry-run"); code != 0 || !strings.Contains(out, "created") {
		t.Fatalf("dry run: %d %s", code, out)
	}
	if data, _ := os.ReadFile(settings); string(data) != original {
		t.Fatal("a dry run changed settings")
	}
	if code, out := run("skill", "setup"); code != 0 || strings.Contains(out, "Codex") {
		t.Fatalf("setup (Claude Code only, Codex not installed): %d %s", code, out)
	}
	skill := filepath.Join(h, ".claude", "skills", "atlantis", "SKILL.md")
	if data, err := os.ReadFile(skill); err != nil || !strings.HasPrefix(string(data), "---\nname: atlantis\n") {
		t.Fatalf("SKILL.md: %v", err)
	}
	data, _ := os.ReadFile(settings)
	s := string(data)
	if !strings.Contains(s, "echo hi") || !strings.Contains(s, "skill hook") || strings.Index(s, "zeta") > strings.Index(s, "alpha") ||
		!strings.Contains(s, "1.50") {
		t.Fatalf("settings after setup:\n%s", s)
	}
	if _, out := run("skill", "setup"); strings.Contains(out, "added") || strings.Contains(out, "created") {
		t.Fatalf("setup again: %s", out)
	}
	if _, out := run("skill", "status", "--json"); !strings.Contains(out, `"hook_state": "current"`) {
		t.Fatalf("status: %s", out)
	}
	// Session naming: kept unless said again.
	run("skill", "setup", "--session-naming")
	run("skill", "setup")
	if data, _ := os.ReadFile(skill); !strings.Contains(string(data), "session rename") {
		t.Fatal("session naming not kept")
	}
	// Someone else's atlantis skill: left alone unless --force.
	other := filepath.Join(h, ".agents", "skills", "atlantis")
	os.MkdirAll(other, 0o755)
	os.WriteFile(filepath.Join(other, "SKILL.md"), []byte("mine"), 0o644)
	if code, _ := run("skill", "setup", "--agent", "codex"); code != 1 {
		t.Fatal("a foreign skill replaced")
	}
	if code, _ := run("skill", "setup", "--agent", "codex", "--force"); code != 0 {
		t.Fatal("--force")
	}
	if code, _ := run("skill", "remove"); code != 0 {
		t.Fatal("remove")
	}
	if _, err := os.Stat(skill); err == nil {
		t.Fatal("skill not removed")
	}
	if data, _ := os.ReadFile(settings); strings.Contains(string(data), "skill hook") || !strings.Contains(string(data), "echo hi") {
		t.Fatalf("settings after remove:\n%s", data)
	}
	if code, _ := run("skill", "setup", "--agent", "nope"); code != 2 {
		t.Fatal("--agent nope")
	}
	// The hook: nothing outside atlantis; where it is, inside.
	t.Setenv("REX_BLOCK", "")
	if _, out := run("skill", "hook"); out != "" {
		t.Fatalf("hook outside: %q", out)
	}
	t.Setenv("REX_BLOCK", "block:1234abcd-0")
	t.Setenv("REX_SESSION", "session:99999999-0")
	if _, out := run("-S", filepath.Join(h, "none.sock"), "skill", "hook"); !strings.Contains(out, "block 1234abcd") {
		t.Fatalf("hook inside: %q", out)
	}
}

// atlantis _resume: run in a child (it replaces the process).
func TestResumeHelper(t *testing.T) {
	if f := os.Getenv("ATLANTIS_TEST_RESUME"); f != "" {
		os.Exit(resumeHelper([]string{f}))
	}
	dir, err := filepath.EvalSymlinks(t.TempDir()) // macOS: /var is /private/var
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "r.json")
	helper := func(argv []string, cwd string) (int, string) {
		data, _ := json.Marshal(map[string]any{"argv": argv, "cwd": cwd})
		os.WriteFile(file, data, 0o600)
		cmd := exec.Command(os.Args[0], "-test.run=^TestResumeHelper$")
		cmd.Env = append(os.Environ(), "ATLANTIS_TEST_RESUME="+file)
		out, _ := cmd.CombinedOutput()
		if _, err := os.Stat(file); err == nil {
			t.Fatal("the file is left")
		}
		return cmd.ProcessState.ExitCode(), string(out)
	}
	// Arguments as they were (spaces, quotes, $), found on PATH, in cwd.
	code, out := helper([]string{"sh", "-c", `printf '%s|' "$PWD" "$@"`, "x", "a b", `it's`, "$HOME"}, dir)
	if code != 0 || out != dir+`|a b|it's|$HOME|` {
		t.Fatalf("resumed: %d %q", code, out)
	}
	if code, out := helper([]string{"sh", "-c", "true"}, filepath.Join(dir, "gone")); code != 1 || !strings.Contains(out, "not resuming") {
		t.Fatalf("a directory gone: %d %q", code, out)
	}
	if code, _ := helper([]string{"no-such-program-here"}, ""); code != 127 {
		t.Fatalf("a program not found: %d", code)
	}
	// The variables the trust rule kept, over the shell's own.
	t.Setenv("KEPT", "shell's")
	data, _ := json.Marshal(map[string]any{"argv": []string{"sh", "-c", `printf '%s|' "$KEPT" "${EMPTY-unset}"`}, "cwd": dir,
		"env": []string{"KEPT=kept", "EMPTY="}})
	os.WriteFile(file, data, 0o600)
	cmd := exec.Command(os.Args[0], "-test.run=^TestResumeHelper$")
	cmd.Env = append(os.Environ(), "ATLANTIS_TEST_RESUME="+file)
	if out, _ := cmd.CombinedOutput(); string(out) != "kept||" {
		t.Fatalf("env: %q", out)
	}
}

// Names go by the server's rules (target.resolve), with the command line's
// positions and app names only when the server finds nothing.
func TestServerRules(t *testing.T) {
	t.Setenv("REX_SESSION", "")
	t.Setenv("REX_BLOCK", "")
	ts := startTestServer(t, "")
	ts.ok(t, "new", "Work", "--window", "Main")
	ts.ok(t, "new", "play", "--window", "main")
	// Labels in any case (the command line's own rules were exact).
	if out := ts.ok(t, "window", "ls", "-s", "WORK", "-q"); len(strings.Fields(out)) != 1 {
		t.Fatalf("a session by label, any case: %q", out)
	}
	ts.ok(t, "split", "-s", "work", "--label", "Logs", "--focus=false", "--", "sleep", "30")
	// A block named without a session: the server looks everywhere.
	if code, _, errOut := ts.run(t, "capture", "-b", "logs"); code != 0 {
		t.Fatalf("a block by label, anywhere: %s", errOut)
	}
	if code, _, _ := ts.run(t, "capture", "-b", "nothing"); code != 1 {
		t.Fatal("a block that isn't there")
	}
	// Ambiguous: refused, with the candidates and where they are.
	code, _, errOut := ts.run(t, "window", "inspect", "-s", "play", "main")
	if code != 0 {
		t.Fatalf("a window in its session: %s", errOut)
	}
	code, _, errOut = ts.run(t, "wait", "main", "--for", "100ms")
	if code != 1 || !strings.Contains(errOut, "could be") || !strings.Contains(errOut, `"Main"`) || !strings.Contains(errOut, `"main"`) {
		t.Fatalf("an ambiguous name: %d %s", code, errOut)
	}
	// The command line's additions: a session's position.
	if out := ts.ok(t, "window", "ls", "-s", "2", "-q"); len(strings.Fields(out)) != 1 {
		t.Fatalf("a session by position: %q", out)
	}
	// An id without its kind.
	sessions := ts.jsonOf(t, "ls")
	id := str(asObject(asSlice(sessions["sessions"])[0]), "session_id")
	if out := ts.ok(t, "window", "ls", "-s", strings.TrimPrefix(id, "session:"), "-q"); len(strings.Fields(out)) != 1 {
		t.Fatalf("a bare id: %q", out)
	}
}

func TestCompletion(t *testing.T) {
	t.Setenv("REX_SESSION", "")
	t.Setenv("REX_BLOCK", "")
	ts := startTestServer(t, "")
	ts.ok(t, "new", "Work", "--window", "Main")
	ts.ok(t, "new", "my proj")
	ts.ok(t, "split", "-s", "work", "--label", "logs", "--focus=false")
	values := func(words ...string) []string {
		var out []string
		for _, line := range completeWords(append([]string{"-S", ts.sock}, words...)) {
			v, _, _ := strings.Cut(line, "\t")
			out = append(out, v)
		}
		return out
	}
	has := func(got []string, want ...string) bool {
		for _, w := range want {
			if !slicesContains(got, w) {
				return false
			}
		}
		return true
	}
	for _, c := range []struct {
		words []string
		want  []string
		not   []string
	}{
		{[]string{"wi"}, []string{"window"}, []string{"wait"}},
		{[]string{"window", "c"}, []string{"close"}, []string{"ls"}},
		{[]string{"skill", ""}, []string{"setup", "status"}, []string{"hook"}}, // hidden
		{[]string{"capture", "--fo"}, []string{"--format"}, nil},
		{[]string{"capture", "--format", ""}, []string{"text", "html", "vt"}, nil},
		{[]string{"kill", ""}, []string{"Work", "my proj"}, nil},
		{[]string{"kill", "w"}, []string{"Work"}, []string{"my proj"}},
		{[]string{"capture", "-s", "work", "-b", ""}, []string{"logs", "shell"}, nil}, // one "shell" in work
		{[]string{"capture", "-b", "l"}, []string{"logs"}, nil},
		{[]string{"window", "ls", "-s", "MY"}, []string{"my proj"}, nil},
		{[]string{"split", "--split", ""}, []string{"right", "below"}, nil},
		{[]string{"run", "--cwd", ""}, []string{":files"}, nil},
		{[]string{"run", "--", ""}, []string{":commands"}, nil},
		{[]string{"run", "--", "vim", ""}, []string{":files"}, nil},
		{[]string{"api", "describe", "session.zoo"}, []string{"session.zoom_block"}, nil},
		{[]string{"server", "start", "--state"}, []string{"--state-dir"}, nil},
		{[]string{"server", "run", "--list"}, []string{"--listen"}, nil},
		{[]string{"completion", ""}, []string{"bash", "zsh", "fish"}, nil},
		{[]string{"session", "rename", "Work", ""}, nil, []string{"Work"}}, // the new name: nothing
	} {
		got := values(c.words...)
		if !has(got, c.want...) {
			t.Errorf("%q: %v, want %v", c.words, got, c.want)
		}
		for _, n := range c.not {
			if slicesContains(got, n) {
				t.Errorf("%q: %v has %s", c.words, got, n)
			}
		}
	}
	// A label two blocks share ("shell") isn't offered: it would be refused.
	if got := values("capture", "-b", "sh"); slicesContains(got, "shell") {
		t.Errorf("an ambiguous label offered: %v", got)
	}
	// Whole ids after "kind:".
	id := str(asObject(asSlice(ts.jsonOf(t, "ls")["sessions"])[0]), "session_id")
	if got := values("kill", id[:10]); len(got) != 1 || got[0] != id {
		t.Errorf("a whole id: %v", got)
	}
	// No server: no names, and no error.
	if got := completeWords([]string{"-S", filepath.Join(t.TempDir(), "none.sock"), "kill", ""}); len(got) != 0 {
		t.Errorf("without a server: %v", got)
	}
	for _, shell := range []string{"bash", "zsh", "fish"} {
		out := ts.ok(t, "completion", shell)
		if !strings.Contains(out, "atlantis __complete") || strings.Contains(out, "@NAME@") {
			t.Errorf("completion %s:\n%s", shell, out)
		}
	}
}

func TestDoTypedValue(t *testing.T) {
	for _, c := range []struct {
		in   string
		typ  any
		want any
		bad  bool
	}{
		{"2", "integer", int64(2), false},
		{"2.5", "integer", nil, true},
		{"2.5", "number", 2.5, false},
		{"true", "boolean", true, false},
		{"42", "string", "42", false},
		{"42", nil, "42", false},
		{"null", []any{"string", "null"}, nil, false},
		{"x", []any{"integer", "string"}, "x", false},
		{"[1,2]", "array", []any{1.0, 2.0}, false},
		{`{"a":1}`, "array", nil, true},
		{`{"a":1}`, "object", map[string]any{"a": 1.0}, false},
	} {
		got, err := typedValue(c.in, c.typ)
		if (err != nil) != c.bad || (!c.bad && fmt.Sprint(got) != fmt.Sprint(c.want)) {
			t.Errorf("typedValue(%q, %v) = %v, %v", c.in, c.typ, got, err)
		}
	}
}

func TestUnknownWord(t *testing.T) {
	for args, want := range map[string]string{
		"pickle":                      "pickle",
		"-S http://x pickle":          "pickle",
		"-v pickle":                   "pickle",
		"ls":                          "",
		"do greet":                    "",
		"--listen 127.0.0.1:1 pickle": "", // serve's flags: serve refuses the word
		"":                            "",
	} {
		if got := unknownWord(strings.Fields(args)); got != want {
			t.Errorf("unknownWord(%q) = %q, want %q", args, got, want)
		}
	}
}

// atlantis do SCRIPT: Lua run here, as rex do runs it: its result as JSON,
// arguments, rex.invoke, rex.wait, handlers and timers, rex.stop's status,
// and rex.client.queue performed on the app.
func TestDoScript(t *testing.T) {
	t.Setenv("REX_SESSION", "")
	t.Setenv("REX_BLOCK", "")
	t.Setenv("REX_CLIENT", "")
	ts := startTestServer(t, "rex.action{name = 'hello', title = 'Hello', run = function(ctx, a) return 'hi ' .. a.who end}\n")
	ts.ok(t, "new", "work")
	dir := t.TempDir()
	script := filepath.Join(dir, "s.lua")
	write := func(src string) {
		if err := os.WriteFile(script, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if out := ts.ok(t, "do", "-e", `return {name = rex.args.name, n = rex.args.n + 1, on = rex.args.on}`, "name=rex", "n=2", "on=true"); out != `{"n":3,"name":"rex","on":true}`+"\n" {
		t.Fatalf("-e: %q", out)
	}
	write(`return "hello " .. (rex.args.name or "world")`)
	if out := ts.ok(t, "do", script, "--args", `{"name": "true"}`); out != `"hello true"`+"\n" {
		t.Fatalf("file: %q", out)
	}
	if code, _, errOut := ts.run(t, "do", "-e", `error("no tests found", 0)`); code != 1 || errOut != "Error: no tests found\n" {
		t.Fatalf("error: %d %q", code, errOut)
	}
	if code, _, _ := ts.run(t, "do", "-e", `rex.stop(3)`); code != 3 {
		t.Fatalf("rex.stop: %d", code)
	}
	if out := ts.ok(t, "do", "-s", "work", "-e", `rex.action{name = 'mine', title = 'Mine', run = function(ctx, a) return a.x end}
		return {rex.invoke('mine', {x = 'own'}), rex.invoke('hello', {who = 'w'}), io.popen == nil, rex.session_id ~= nil}`); out != `["own","hi w",true,true]`+"\n" {
		t.Fatalf("invoke: %q", out)
	}

	// A split whose program exits at once: rex.wait still sees it.
	write(`local split, err = rex.session.new_split{direction = 'horizontal', side = 'after', focus = false,
		layout = rex.layout.block{flavor = 'com.superlogical.terminal.shell', options = {command = {'sh', '-c', 'exit 4'}, exit = {on_completion = false}}}}
		if err then error(err, 0) end
		local ev = rex.wait('terminal.child_exited', {block_id = split.block_ids[1]}, 10)
		return ev.exit_code`)
	if out := ts.ok(t, "do", "-s", "work", script); out != "4\n" {
		t.Fatalf("wait: %q", out)
	}

	// A handler (the event's session for calls), a timer, rex.stop with a
	// status, and an error in a handler that the script outlives.
	write(`local n = 0
		rex.on('terminal.child_exited', function(ctx, ev)
		  n = n + 1
		  if n == 1 then error('first') end
		  local v = rex.session.view{}
		  if v and ctx.block_id then rex.stop(ev.exit_code) end
		end)
		local function run(code) rex.session.new_window{layout = rex.layout.block{flavor = 'com.superlogical.terminal.shell', options = {command = {'sh', '-c', 'exit ' .. code}}}} end
		rex.after(0.1, function() run(5) end)
		rex.after(0.6, function() run(6) end)`)
	code, out, errOut := ts.run(t, "do", "-s", "work", "--for", "8s", script)
	if code != 6 || !strings.Contains(errOut, "listening: 1 handler, 2 timers, session work") || !strings.Contains(errOut, "Error: "+script+":4: first") {
		t.Fatalf("handlers: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := ts.run(t, "do", "-s", "work", "--fail-fast", "--for", "8s", script); code != 1 || strings.Count(errOut, "first") != 1 {
		t.Fatalf("--fail-fast: %d %q", code, errOut)
	}
	if code, _, _ := ts.run(t, "do", "-s", "work", "--for", "300ms", "-e", `rex.on('terminal.bell', function() end)`); code != 0 {
		t.Fatalf("--for: %d", code)
	}

	// rex.client.queue: performed on the app, now.
	ctx := context.Background()
	app, err := client.Dial(ctx, client.Endpoint{Socket: ts.sock}, client.Options{Name: "PuddleJumper", Kind: "app", Events: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if _, err := app.Call(ctx, "client.keymap", object{"actions": []any{
		object{"name": "client.notify", "kind": "client", "title": "Notify"}}}); err != nil {
		t.Fatal(err)
	}
	performed := make(chan object, 1)
	go func() {
		for m := range app.Events() {
			p := asObject(m["payload"])
			if str(p, "type") == "client_perform_requested" {
				req := asObject(p["payload"])
				app.Call(ctx, "client.reply", object{"call_id": req["call_id"], "result": object{}})
				performed <- req
				return
			}
		}
	}()
	if out := ts.ok(t, "do", "-s", "work", "-e", `rex.client.queue('client.notify', {title = 'T'}); return 'queued'`); out != `"queued"`+"\n" {
		t.Fatalf("queue: %q", out)
	}
	select {
	case req := <-performed:
		if str(req, "action") != "client.notify" || str(asObject(req["args"]), "title") != "T" {
			t.Fatalf("performed %v", req)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the app wasn't asked to perform client.notify")
	}
}

// atlantis open: as rex open, client.url.open on the app, a file here as
// a file:// URL.
func TestOpen(t *testing.T) {
	ts := startTestServer(t, "")
	ctx := context.Background()
	app, err := client.Dial(ctx, client.Endpoint{Socket: ts.sock}, client.Options{Name: "PuddleJumper", Kind: "app", Events: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if _, err := app.Call(ctx, "client.keymap", object{"actions": []any{
		object{"name": "client.url.open", "kind": "client", "title": "Open a Link Here"}}}); err != nil {
		t.Fatal(err)
	}
	performed := make(chan object, 8)
	go func() {
		for m := range app.Events() {
			p := asObject(m["payload"])
			if str(p, "type") == "client_perform_requested" {
				req := asObject(p["payload"])
				app.Call(ctx, "client.reply", object{"call_id": req["call_id"], "result": object{}})
				performed <- req
			}
		}
	}()
	dir := t.TempDir()
	file := filepath.Join(dir, "report pdf.txt")
	os.WriteFile(file, []byte("x"), 0o600)
	if code, _, errOut := ts.run(t, "-v", "open", "https://example.com/login", file); code != 0 ||
		!strings.Contains(errOut, "the only app connected") {
		t.Fatalf("open: %d %q", code, errOut)
	}
	for _, want := range []string{"https://example.com/login", "file://" + strings.ReplaceAll(file, " ", "%20")} {
		select {
		case req := <-performed:
			if str(req, "action") != "client.url.open" || str(asObject(req["args"]), "url") != want {
				t.Fatalf("performed %v, want %s", req, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("nothing performed for %s", want)
		}
	}
	for _, bad := range []string{dir, "nonsense"} {
		if code, _, _ := ts.run(t, "open", bad); code != 1 {
			t.Errorf("open %s: %d", bad, code)
		}
	}
	if code, _, _ := ts.run(t, "open"); code != 2 {
		t.Error("open with nothing")
	}
}

func TestDefaultBrowser(t *testing.T) {
	found := func(string) (string, error) { return "/usr/bin/atlantis-open", nil }
	missing := func(string) (string, error) { return "", errors.New("not found") }
	env := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i+1 < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	for _, c := range []struct {
		what, goos string
		getenv     func(string) string
		look       func(string) (string, error)
		want       string
	}{
		{"linux", "linux", env(), found, "atlantis-open"},
		{"BROWSER set", "linux", env("BROWSER", "firefox"), found, ""},
		{"REX_BROWSER=off", "linux", env("REX_BROWSER", "off"), found, ""},
		{"REX_BROWSER=OFF", "freebsd", env("REX_BROWSER", "OFF"), found, ""},
		{"REX_BROWSER other", "linux", env("REX_BROWSER", "on"), found, "atlantis-open"},
		{"macOS", "darwin", env(), found, ""},
		{"Windows", "windows", env(), found, ""},
		{"not installed", "linux", env(), missing, ""},
	} {
		if got := defaultBrowser(c.goos, c.getenv, c.look); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

func TestEnvOption(t *testing.T) {
	here := map[string]string{"HERE": "h=1", "EMPTY": ""}
	lookup := func(n string) (string, bool) { v, ok := here[n]; return v, ok }
	got, err := envOption([]string{"A=1", "B=1=2", "C=", "HERE", "EMPTY", "NOT_HERE"}, lookup)
	want := object{"A": "1", "B": "1=2", "C": "", "HERE": "h=1", "EMPTY": "", "NOT_HERE": nil}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("envOption: %v, %v; want %v", got, err, want)
	}
	if _, err := envOption([]string{"=x"}, lookup); err == nil || err.Error() != `--env: environment variable "=x" has no name` {
		t.Errorf("=x: %v", err)
	}
}
