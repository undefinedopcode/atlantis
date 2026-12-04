package resume

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const sid = "4394937c-b07a-4bd5-b6d0-034e7091ff1f"

// fake is a process tree: pid → (argv, parent).
type fake map[int]struct {
	argv   []string
	parent int
}

func (f fake) process(pid, leader int) Process {
	return Process{Pid: pid, Leader: leader,
		Argv: func(p int) []string { return f[p].argv },
		Name: func(p int) string {
			a := f[p].argv
			if len(a) == 0 {
				return ""
			}
			return filepath.Base(a[0])
		},
		Exe:    func(int) string { return "" },
		Parent: func(p int) int { return f[p].parent }}
}

// A shell (10) running claude (20).
func tree(claude ...string) fake {
	return fake{10: {[]string{"-zsh"}, 1}, 20: {claude, 10}}
}

func TestClaudeBuiltin(t *testing.T) {
	rs := Build(nil, "/home/u")
	report := []string{"claude", "--resume", sid, "--model", "opus"}

	v := rs.Check(report, "/home/u/code", tree("claude", "--model", "opus", "fix the bug").process(20, 10))
	if !v.Trusted || v.Rule != "claude" || !reflect.DeepEqual(v.Command, report) {
		t.Fatalf("plain: %+v", v)
	}
	// The command comes from the rule: flags the process had, kept ones only,
	// whatever the report said after the command part.
	v = rs.Check([]string{"claude", "--resume", sid}, "/x",
		tree("node", "/opt/homebrew/bin/claude", "-c", "--add-dir", "/a", "/b", "--permission-mode=plan").process(20, 10))
	want := []string{"claude", "--resume", sid, "--add-dir", "/a", "/b", "--permission-mode=plan"}
	if !v.Trusted || !reflect.DeepEqual(v.Command, want) {
		t.Fatalf("node, dropped and many: %+v", v)
	}

	for _, c := range []struct {
		what   string
		report []string
		proc   Process
		reason string
	}{
		{"not a uuid", []string{"claude", "--resume", "nope"}, tree("claude").process(20, 10), NoRule},
		{"a path, not the name", []string{"/usr/bin/claude", "--resume", sid}, tree("claude").process(20, 10), NoRule},
		{"print mode", report, tree("claude", "-p", "hi").process(20, 10), FlagNotListed},
		{"a value for a bare flag", report, tree("claude", "--verbose=1").process(20, 10), FlagValue},
		{"a flag without its value", report, tree("claude", "--model").process(20, 10), FlagValue},
		{"another program", report, tree("vim").process(20, 10), ProgramDiffers},
		{"under a sandbox", report, fake{10: {[]string{"zsh"}, 1}, 15: {[]string{"sandbox-exec"}, 10},
			20: {[]string{"claude"}, 15}}.process(20, 10), Wrapped},
		{"unreadable", report, fake{10: {[]string{"zsh"}, 1}}.process(20, 10), LaunchUnreadable},
	} {
		if v := rs.Check(c.report, "/x", c.proc); v.Trusted || v.Reason != c.reason {
			t.Errorf("%s: %+v, want %s", c.what, v, c.reason)
		}
	}
	// What the report has after the command part doesn't count (Rex, API
	// revision 25): the command is built from the process's flags.
	for _, extra := range [][]string{{"do this"}, {"--evil"}, {"--dangerously-skip-permissions", "--model", "opus"}} {
		got := rs.Check(append([]string{"claude", "--resume", sid}, extra...), "/x", tree("claude", "--model", "sonnet").process(20, 10))
		if want := []string{"claude", "--resume", sid, "--model", "sonnet"}; !got.Trusted || !reflect.DeepEqual(got.Command, want) {
			t.Errorf("report with %q: %+v", extra, got)
		}
	}
	// Rex's example: a rule that drops a flag the hook reports.
	drop := Build([]Op{{Key: "resume.trust.claude.flags.--dangerously-skip-permissions", Value: "drop"}}, "/home/u")
	got := drop.Check([]string{"claude", "--resume", sid, "--dangerously-skip-permissions", "--model", "opus"}, "/x",
		tree("claude", "--dangerously-skip-permissions", "--model", "opus").process(20, 10))
	if want := []string{"claude", "--resume", sid, "--model", "opus"}; !got.Trusted || !reflect.DeepEqual(got.Command, want) {
		t.Errorf("a dropped flag: %+v", got)
	}
	// Nested shells are fine; the first process itself is too.
	nested := fake{10: {[]string{"zsh"}, 1}, 15: {[]string{"/bin/bash"}, 10}, 20: {[]string{"claude"}, 15}}
	if v := rs.Check(report[:3], "/x", nested.process(20, 10)); !v.Trusted {
		t.Errorf("nested shells: %+v", v)
	}
	if v := rs.Check(report[:3], "/x", fake{20: {[]string{"claude"}, 1}}.process(20, 20)); !v.Trusted {
		t.Errorf("first process: %+v", v)
	}
	// Codex: its command and nothing after it.
	if v := rs.Check([]string{"codex", "resume", sid}, "/x", tree("codex", "--yolo").process(20, 10)); !v.Trusted {
		t.Errorf("codex: %+v", v)
	}
	if v := rs.Check([]string{"codex", "resume", sid, "-x"}, "/x", tree("codex").process(20, 10)); v.Reason != FlagsDiffer {
		t.Errorf("codex with more: %+v", v)
	}
}

func TestChanges(t *testing.T) {
	ops := func(kv ...any) []Op {
		var out []Op
		for i := 0; i < len(kv); i += 2 {
			out = append(out, Op{Key: kv[i].(string), Value: kv[i+1], Source: "init.lua:" + string(rune('1'+i/2))})
		}
		return out
	}
	report := []string{"claude", "--resume", sid}
	p := tree("claude", "--dangerously-skip-permissions").process(20, 10)

	rs := Build(ops("resume.trust.codex", false, "resume.trust.claude.dir", "~/code",
		"resume.trust.claude.flags.--dangerously-skip-permissions", false), "/home/u")
	if got := names(rs); !reflect.DeepEqual(got, []string{"claude", "copilot", "crush", "gemini", "opencode", "pi", "vibe"}) {
		t.Fatalf("rules: %v", got)
	}
	if !reflect.DeepEqual(rs.Off, []string{"codex removed at init.lua:1"}) {
		t.Fatalf("off: %v", rs.Off)
	}
	if v := rs.Check(report, "/home/u/code/x", p); v.Reason != FlagNotListed {
		t.Errorf("removed flag: %+v", v)
	}
	plain := tree("claude").process(20, 10)
	if v := rs.Check(report, "/home/u/code/x", plain); !v.Trusted {
		t.Errorf("in ~/code: %+v", v)
	}
	if v := rs.Check(report, "/home/u/codex", plain); v.Reason != DirNotAllowed {
		t.Errorf("beside ~/code: %+v", v)
	}
	if got := rs.List[0].Changes; len(got) != 2 || !strings.Contains(got[1], "--dangerously-skip-permissions removed") {
		t.Errorf("changes: %v", got)
	}

	// A mistake in a change leaves out the whole built-in rule.
	rs = Build(ops("resume.trust.claude.flags.--model", "keeep"), "/h")
	if len(rs.List) != 7 || len(rs.Diagnostics) != 1 ||
		!strings.Contains(rs.Diagnostics[0].Message, `unknown action "keeep" (did you mean "keep"?), so this rule is ignored`) {
		t.Fatalf("mistake: %v %v", names(rs), rs.Diagnostics)
	}

	// defaults off: built-ins go, a changed one with a warning; one set in
	// full stays.
	rs = Build(ops("resume.trust.codex.dir", "/w", "resume.defaults", false,
		"resume.trust.claude", map[string]any{
			"command": []any{"claude", "--resume", map[string]any{"__rexmatch": "uuid"}},
			"flags":   map[string]any{"--model": map[string]any{"1": "keep", "values": 1.0}, "--continue": "drop"},
		}), "/h")
	if len(rs.List) != 1 || rs.List[0].Name != "claude" || len(rs.Off) != 7 || len(rs.Diagnostics) != 1 {
		t.Fatalf("defaults off: %v %v %v", names(rs), rs.Off, rs.Diagnostics)
	}
	if v := rs.Check(report, "/", tree("claude", "--model", "x", "--continue").process(20, 10)); !v.Trusted ||
		!reflect.DeepEqual(v.Command, append(report, "--model", "x")) {
		t.Errorf("own claude rule: %+v", v)
	}
	if v := rs.Check(report, "/", tree("claude", "--verbose").process(20, 10)); v.Reason != FlagNotListed {
		t.Errorf("own rule, unlisted flag: %+v", v)
	}
}

func TestUnder(t *testing.T) {
	home := t.TempDir()
	sessions := filepath.Join(home, ".local/state/nvim/sessions")
	os.MkdirAll(sessions, 0o755)
	os.WriteFile(filepath.Join(sessions, "work.vim"), nil, 0o644)
	os.Symlink("/etc/passwd", filepath.Join(sessions, "sneaky.vim"))
	rs := Build([]Op{{Key: "resume.trust.nvim", Source: "init.lua:1", Value: map[string]any{
		"command": []any{"nvim", "-S", map[string]any{"__rexmatch": "under", "dir": "~/.local/state/nvim/sessions"}},
	}}}, home)
	p := tree("nvim", "-S", "x").process(20, 10)
	good := []string{"nvim", "-S", filepath.Join(sessions, "work.vim")}
	if v := rs.Check(good, "/", p); !v.Trusted || v.Rule != "nvim" {
		t.Fatalf("under: %+v", v)
	}
	for _, bad := range []string{sessions, filepath.Join(sessions, "../x.vim"), "/tmp/x.vim", "work.vim"} {
		if v := rs.Check([]string{"nvim", "-S", bad}, "/", p); v.Reason != NoRule {
			t.Errorf("%s: %+v", bad, v)
		}
	}
	if v := rs.CheckSaved(good, "/"); !v.Trusted {
		t.Errorf("saved: %+v", v)
	}
	if v := rs.CheckSaved([]string{"nvim", "-S", filepath.Join(sessions, "sneaky.vim")}, "/"); v.Trusted {
		t.Errorf("a link out of the directory: %+v", v)
	}
}

func TestSaved(t *testing.T) {
	rs := Builtins()
	cmd := []string{"claude", "--resume", sid, "--model", "opus"}
	if v := rs.CheckSaved(cmd, "/"); !v.Trusted {
		t.Fatalf("saved: %+v", v)
	}
	// The rule changed since: a flag now dropped or gone isn't resumed.
	rs = Build([]Op{{Key: "resume.trust.claude.flags.--model", Value: "drop", Source: "x"}}, "/h")
	if v := rs.CheckSaved(cmd, "/"); v.Reason != FlagsDiffer {
		t.Fatalf("dropped since: %+v", v)
	}
	if v := IncompleteRules().CheckSaved(cmd, "/"); v.Reason != ConfigIncomplete {
		t.Fatalf("incomplete: %+v", v)
	}
}

func TestReport(t *testing.T) {
	got, reason := Report(ClaudeRule(), []string{"claude", "--resume", sid},
		[]string{"--model", "opus", "-c", "--debug", "api", "do the thing", "--", "--model", "x"})
	if reason != "" || !reflect.DeepEqual(got, []string{"claude", "--resume", sid, "--model", "opus", "--debug", "api"}) {
		t.Fatalf("report: %v %s", got, reason)
	}
	if _, reason := Report(ClaudeRule(), nil, []string{"-p"}); reason != FlagNotListed {
		t.Fatalf("print: %s", reason)
	}
}

func names(rs *Rules) []string {
	var out []string
	for _, r := range rs.List {
		out = append(out, r.Name)
	}
	return out
}

// What Rex 1.0.2 added to rules, with its documented examples.

func uuidM(prefix string) map[string]any {
	m := map[string]any{"__rexmatch": "uuid"}
	if prefix != "" {
		m["prefix"] = prefix
	}
	return m
}

func TestRefuseAndValues(t *testing.T) {
	report := []string{"claude", "--resume", sid}
	rs := Build([]Op{
		{Key: "resume.trust.claude.flags.--verbose", Value: "refuse", Source: "a:1"},
		{Key: "resume.trust.claude.flags.--model", Value: "drop", Source: "a:2"},
	}, "/h")
	if v := rs.Check(report, "/", tree("claude", "--verbose").process(20, 10)); v.Reason != FlagNotListed {
		t.Errorf("refused flag: %+v", v)
	}
	// "drop" alone keeps how many values --model takes.
	if f := rs.Rule("claude").Flags["--model"]; f.Keep || f.Values != ValuesOne {
		t.Errorf("--model after drop: %+v", f)
	}
	if v := rs.Check(report, "/", tree("claude", "--model", "opus", "--bare").process(20, 10)); !v.Trusted ||
		!reflect.DeepEqual(v.Command, append(report, "--bare")) {
		t.Errorf("dropped --model: %+v", v)
	}
	// In a whole rule: "refuse" and false leave the flag out; values "none".
	rs = Build([]Op{{Key: "resume.trust.x", Source: "a:1", Value: map[string]any{
		"command": []any{"x"},
		"flags": map[string]any{"-a": "refuse", "-b": map[string]any{"1": "keep", "values": "none"}, "-c": false,
			"-d": map[string]any{"action": "refuse", "values": 1.0}},
	}}}, "/h")
	r := rs.Rule("x")
	if r == nil || len(r.Flags) != 1 || r.Flags["-b"] != (Flag{true, ValuesNone}) {
		t.Fatalf("whole rule: %+v %v", r, rs.Diagnostics)
	}
}

func TestDirFalse(t *testing.T) {
	rs := Build([]Op{
		{Key: "resume.trust.claude.dir", Value: "~/code", Source: "a:1"},
		{Key: "resume.trust.claude.dir", Value: false, Source: "a:2"},
	}, "/h")
	if v := rs.Check([]string{"claude", "--resume", sid}, "/elsewhere", tree("claude").process(20, 10)); !v.Trusted {
		t.Errorf("dir = false: %+v", v)
	}
}

func TestExcept(t *testing.T) {
	rs := Builtins()
	report := []string{"crush", "--session", sid}
	for _, c := range []struct {
		argv []string
		ok   bool
	}{
		{[]string{"crush", "run", "fix the tests"}, false},
		{[]string{"crush", "-y", "run", "fix the tests"}, false},
		{[]string{"crush", "-c", "run"}, true}, // run is -c's value
		{[]string{"crush", "run the tests"}, true},
		{[]string{"crush", "--", "run"}, true},
		{[]string{"crush", "server"}, false},
	} {
		v := rs.Check(report, "/", tree(c.argv...).process(20, 10))
		if v.Trusted != c.ok || !c.ok && v.Reason != WordExcepted {
			t.Errorf("%q: %+v", c.argv, v)
		}
	}
	if v := rs.Check([]string{"claude", "--resume", sid}, "/", tree("claude", "mcp", "list").process(20, 10)); v.Reason != WordExcepted {
		t.Errorf("claude mcp: %+v", v)
	}
	// false clears it; one word is a list of one.
	rs = Build([]Op{{Key: "resume.trust.crush.except", Value: false, Source: "a:1"}}, "/h")
	if v := rs.Check(report, "/", tree("crush", "run").process(20, 10)); !v.Trusted {
		t.Errorf("except false: %+v", v)
	}
	rs = Build([]Op{{Key: "resume.trust.crush.except", Value: "server", Source: "a:1"}}, "/h")
	if got := rs.Rule("crush").Except; !reflect.DeepEqual(got, []string{"server"}) {
		t.Errorf("one word: %v", got)
	}
	// Mistakes, in Rex's words.
	for _, c := range []struct {
		rule map[string]any
		want string
	}{
		{map[string]any{"command": []any{"x"}, "except": []any{"run"}}, "except needs flags, because Rex finds the first plain argument"},
		{map[string]any{"command": []any{"x"}, "flags": []any{}, "except": []any{"-r"}}, `except: "-r": a flag is never a plain argument, so it never matches`},
		{map[string]any{"comand": []any{"x"}}, `unknown member "comand" (did you mean "command"?)`},
		{map[string]any{"command": []any{"x"}, "flags": map[string]any{"-a": map[string]any{"1": "keep", "values": "nones"}}}, `unknown values "nones" (did you mean "none"?)`},
		{map[string]any{"command": []any{"x", map[string]any{"__rexmatch": "id", "prefix": ""}}}, "rex.match.id: prefix must be a non-empty string"},
		{map[string]any{"command": []any{"x", map[string]any{"__rexmatch": "under", "dir": "/t", "prefix": "a"}}}, "only rex.match.uuid, rex.match.id and rex.match.name take a prefix"},
	} {
		rs := Build([]Op{{Key: "resume.trust.x", Value: c.rule, Source: "a:1"}}, "/h")
		if rs.Rule("x") != nil || len(rs.Diagnostics) != 1 || !strings.Contains(rs.Diagnostics[0].Message, c.want) {
			t.Errorf("%v: %v", c.rule, rs.Diagnostics)
		}
	}
	rs = Build([]Op{{Key: "resume.trust.claude.flgs.--x", Value: "keep", Source: "a:1"}}, "/h")
	if len(rs.Diagnostics) != 1 || !strings.Contains(rs.Diagnostics[0].Message, `resume.trust.claude: unknown member "flgs" (did you mean "flags"?), so this rule is ignored`) {
		t.Errorf("part typo: %v", rs.Diagnostics)
	}
}

func TestNamesAndPrefixes(t *testing.T) {
	rs := Build([]Op{
		{Key: "resume.trust.amp", Source: "a:1", Value: map[string]any{
			"command": []any{[]any{"amp", "ampcode"}, "threads", "continue", uuidM("T-")}}},
		{Key: "resume.trust.my", Source: "a:2", Value: map[string]any{
			"command": []any{"my", "go", map[string]any{"__rexmatch": "name"}}}},
	}, "/h")
	for _, prog := range []string{"amp", "ampcode"} {
		if v := rs.Check([]string{prog, "threads", "continue", "T-" + sid}, "/", tree(prog).process(20, 10)); !v.Trusted || v.Rule != "amp" {
			t.Errorf("%s: %+v", prog, v)
		}
	}
	if v := rs.Check([]string{"amp", "threads", "continue", sid}, "/", tree("amp").process(20, 10)); v.Reason != NoRule {
		t.Errorf("no prefix: %+v", v)
	}
	if got := rs.Rule("amp").CommandText(); got != "amp|ampcode threads continue T-<uuid>" {
		t.Errorf("text: %s", got)
	}
	// rex.match.name as Rex 1.0.2 decides it (probed on a real server).
	for name, ok := range map[string]bool{
		"my-proj": true, "1234.tty.host": true, "deploy/web": true, "a": true, "A_Z": true, "a..b": true,
		"x/": true, "x//y": true, "a@b": true, "a:b": true, "_x": true, "x-": true, "x/-y": true, "0": true,
		strings.Repeat("a", 255): true,
		".hidden":                false, "-x": false, "../x": false, "/abs": false, "a b": false, "a+b": false, "a~b": false,
		"é": false, "./x": false, "x/.": false, "x/..": false, "x/.y": false, "x/../y": false, "a=b": false,
		"a,b": false, "x$": false, "@x": false, ":x": false, "": false, strings.Repeat("a", 256): false,
	} {
		v := rs.Check([]string{"my", "go", name}, "/", tree("my").process(20, 10))
		if v.Trusted != ok {
			t.Errorf("name %q: %+v", name, v)
		}
	}
}

func TestPythonLauncher(t *testing.T) {
	rs := Build([]Op{{Key: "resume.trust.hermes", Source: "a:1", Value: map[string]any{
		"command": []any{"hermes", "--resume", uuidM("")}}}}, "/h")
	report := []string{"hermes", "--resume", sid}
	for _, argv := range [][]string{
		{"/usr/bin/python3", "-I", "/opt/hermes/bin/hermes"},
		{"python3.12", "-u", "-W", "ignore", "-X", "utf8", "/opt/hermes/bin/hermes"},
		{"python", "/opt/hermes/bin/hermes"},
	} {
		if v := rs.Check(report, "/", tree(argv...).process(20, 10)); !v.Trusted {
			t.Errorf("%q: %+v", argv, v)
		}
	}
	for _, argv := range [][]string{
		{"python3", "-m", "hermes"},
		{"python3", "-c", "import hermes", "hermes"},
	} {
		if v := rs.Check(report, "/", fake{10: {[]string{"zsh"}, 1}, 20: {argv, 10}}.process(20, 10)); v.Trusted {
			t.Errorf("%q: %+v", argv, v)
		}
	}
}

// API revision 31: env, as Rex 1.0.2 reads it (probed with rex config check).
func TestEnv(t *testing.T) {
	if got := Builtins().Rule("claude").KeptEnv(); !reflect.DeepEqual(got, []string{"CLAUDE_CONFIG_DIR"}) {
		t.Fatalf("built in: %v", got)
	}
	rs := Build([]Op{
		{Key: "resume.trust.e1", Source: "a:1", Value: map[string]any{"command": []any{"e1"},
			"env": map[string]any{"FOO": "keep", "BAR": "drop", "GONE": false}}},
		{Key: "resume.trust.claude.env.MY_HOME", Value: "keep", Source: "a:2"},
		{Key: "resume.trust.claude.env.CLAUDE_CONFIG_DIR", Value: "drop", Source: "a:3"},
		{Key: "resume.trust.codex.env.CODEX_HOME", Value: false, Source: "a:4"},
		{Key: "resume.trust.e2", Source: "a:5", Value: map[string]any{"command": []any{"e2"}, "env": []any{}}},
	}, "/h")
	if len(rs.Diagnostics) != 0 {
		t.Fatal(rs.Diagnostics)
	}
	e1 := rs.Rule("e1")
	if !reflect.DeepEqual(e1.Env, map[string]string{"FOO": "keep", "BAR": "drop"}) || !reflect.DeepEqual(e1.KeptEnv(), []string{"FOO"}) {
		t.Errorf("e1: %v", e1.Env)
	}
	if got := rs.Rule("claude").KeptEnv(); !reflect.DeepEqual(got, []string{"MY_HOME"}) {
		t.Errorf("claude: %v", got)
	}
	if got := rs.Rule("codex").KeptEnv(); len(got) != 0 {
		t.Errorf("codex: %v", got)
	}
	// From an environment: kept ones present (empty too), sorted, the last
	// of a name.
	got := e1.EnvFrom([]string{"FOO=1", "BAR=2", "PATH=/bin", "FOO=", "X"})
	if !reflect.DeepEqual(got, []string{"FOO="}) {
		t.Errorf("EnvFrom: %v", got)
	}
	if got := (*Rule)(nil).EnvFrom([]string{"FOO=1"}); got != nil {
		t.Errorf("no rule: %v", got)
	}
	for _, c := range []struct {
		env  any
		want string
	}{
		{map[string]any{"1BAD": "keep"}, `env: "1BAD": a variable name may contain only ASCII letters, digits and underscores, and may not start with a digit`},
		{map[string]any{"A-B": "keep"}, `env: "A-B": a variable name may contain only ASCII letters`},
		{map[string]any{"FOO": "kep"}, `env: "FOO": unknown action "kep" (did you mean "keep"?)`},
		{"FOO", "env: must be a table keyed by variable name, or false for none"},
		{[]any{"FOO", "BAR"}, "env: must be a table keyed by variable name, or false for none"},
		{map[string]any{"OSC7577_TOKEN": "keep"}, `env: "OSC7577_TOKEN": Rex sets this variable for each terminal, and reserves every name that starts with REX_, so a rule can't keep it`},
		{map[string]any{"rex_block": "keep"}, `env: "rex_block": Rex sets this variable`},
		{map[string]any{"TERM_PROGRAM_VERSION": "keep"}, `env: "TERM_PROGRAM_VERSION": Rex sets this variable`},
		{map[string]any{"PWD": "keep"}, `env: "PWD": Rex sets this variable`},
	} {
		rs := Build([]Op{{Key: "resume.trust.x", Source: "a:1", Value: map[string]any{"command": []any{"x"}, "env": c.env}}}, "/h")
		if rs.Rule("x") != nil || len(rs.Diagnostics) != 1 || !strings.Contains(rs.Diagnostics[0].Message, c.want) {
			t.Errorf("%v: %v", c.env, rs.Diagnostics)
		}
	}
	// What Rex lets a rule keep.
	for _, name := range []string{"PATH", "HOME", "SSH_AUTH_SOCK", "LD_PRELOAD", "TERMINFO", "LC_TERMINAL", "_"} {
		rs := Build([]Op{{Key: "resume.trust.x", Source: "a:1", Value: map[string]any{"command": []any{"x"},
			"env": map[string]any{name: "keep"}}}}, "/h")
		if rs.Rule("x") == nil {
			t.Errorf("%s: %v", name, rs.Diagnostics)
		}
	}
}
