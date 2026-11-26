package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/undefinedopcode/atlantis/internal/identity"
	"github.com/undefinedopcode/atlantis/internal/server"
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
	ts.ok(t, "session", "new") // "Shell"
	if got := strings.Join(ts.labels(t), ","); got != "work,build box,Shell" {
		t.Fatalf("labels %s", got)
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
	ts := startTestServer(t, "rex.action{name = 'hello', run = function() return 'hi' end}\nrex.bind('ctrl+h', 'hello')\n")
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
}
