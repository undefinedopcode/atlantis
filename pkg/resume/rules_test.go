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
	if len(rs.List) != 2 || rs.List[0].Name != "claude" || rs.List[1].Name != "opencode" {
		t.Fatalf("rules: %v", names(rs))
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
	if len(rs.List) != 2 || len(rs.Diagnostics) != 1 ||
		!strings.Contains(rs.Diagnostics[0].Message, `unknown action "keeep", want "keep" or "drop", so this rule is ignored`) {
		t.Fatalf("mistake: %v %v", names(rs), rs.Diagnostics)
	}

	// defaults off: built-ins go, a changed one with a warning; one set in
	// full stays.
	rs = Build(ops("resume.trust.codex.dir", "/w", "resume.defaults", false,
		"resume.trust.claude", map[string]any{
			"command": []any{"claude", "--resume", map[string]any{"__rexmatch": "uuid"}},
			"flags":   map[string]any{"--model": map[string]any{"1": "keep", "values": 1.0}, "--continue": "drop"},
		}), "/h")
	if len(rs.List) != 1 || rs.List[0].Name != "claude" || len(rs.Off) != 2 || len(rs.Diagnostics) != 1 {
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
