package resume

import (
	"reflect"
	"strings"
	"testing"
)

// Rex's ssh example (docs: Resume Rules, Detecting Programs), and the
// command lines probed on Rex 0.1.0alpha2705.
func sshRules(t *testing.T) *Rules {
	t.Helper()
	rs := Build([]Op{{Key: "resume.trust.ssh", Source: "init.lua:1", Value: map[string]any{
		"command": []any{"ssh", map[string]any{"__rexmatch": "any"}},
		"flags": map[string]any{"-A": "keep", "-v": "drop", "-p": map[string]any{"action": "keep", "values": 1.0},
			"-q": map[string]any{"action": "drop", "values": 1.0}},
		"detect": true,
	}}}, "/home/u")
	if len(rs.Diagnostics) > 0 {
		t.Fatalf("diagnostics: %v", rs.Diagnostics)
	}
	return rs
}

func TestDetect(t *testing.T) {
	rs := sshRules(t)
	for _, c := range []struct {
		line   string
		named  bool
		reason string
		want   string
	}{
		{"ssh -A devbox", true, "", "ssh -A devbox"},
		{"ssh devbox -A", true, "", "ssh devbox -A"},
		{"ssh -v -A devbox", true, "", "ssh -A devbox"},
		{"ssh -p 22 devbox", true, "", "ssh -p 22 devbox"},
		{"ssh -q x -A devbox", true, "", "ssh -A devbox"},
		{"/usr/bin/ssh -A devbox", true, "", "ssh -A devbox"},
		{"ssh -A", false, "", ""},
		{"ssh devbox ls", true, ExtraArgument, ""},
		{"ssh -- devbox", true, ExtraArgument, ""},
		{"ssh -Av devbox", true, FlagNotListed, ""},
		{"ssh -x devbox", true, FlagNotListed, ""},
		{"ssh -p2200 devbox", true, FlagNotListed, ""},
		{"ssh devbox -p", true, FlagValue, ""},
		{"vim devbox", false, "", ""},
	} {
		argv := strings.Fields(c.line)
		v, named := rs.Detect(argv, "/home/u", tree(argv...).process(20, 10))
		if named != c.named || v.Reason != c.reason || v.Trusted != (c.want != "") ||
			c.want != "" && strings.Join(v.Command, " ") != c.want {
			t.Errorf("%s: named %v %+v", c.line, named, v)
		}
	}
	// Trailing empty arguments don't count (npm's "npm run dev" "" "").
	if v, named := rs.Detect([]string{"ssh", "devbox", "", ""}, "/", tree("ssh", "devbox").process(20, 10)); !named || !v.Trusted {
		t.Errorf("trailing empties: %v %+v", named, v)
	}
	// Under another program (sudo): named, not trusted.
	sudo := fake{10: {[]string{"zsh"}, 1}, 15: {[]string{"sudo"}, 10}, 20: {[]string{"ssh", "devbox"}, 15}}
	if v, named := rs.Detect([]string{"ssh", "devbox"}, "/", sudo.process(20, 10)); !named || v.Reason != Wrapped {
		t.Errorf("under sudo: %v %+v", named, v)
	}
}

func TestDetectRules(t *testing.T) {
	// Rex's table: words, a rule without flags, rex.match.under.
	rs := Build([]Op{
		{Key: "resume.trust.hosts", Value: map[string]any{"command": []any{"ssh", []any{"devbox", "build1"}}, "detect": true}},
		{Key: "resume.trust.htop", Value: map[string]any{"command": []any{"htop"}, "detect": true}},
		{Key: "resume.trust.nvim", Value: map[string]any{"command": []any{"nvim", map[string]any{"__rexmatch": "under", "dir": "~/code"}}, "detect": true}},
		{Key: "resume.trust.dev", Value: map[string]any{"command": []any{"npm run dev"}, "run": []any{"npm", "run", "dev"}, "detect": true}},
	}, "/home/u")
	if len(rs.Diagnostics) > 0 {
		t.Fatalf("diagnostics: %v", rs.Diagnostics)
	}
	check := func(line, cwd string, trusted bool, want string) {
		t.Helper()
		argv := strings.Fields(line)
		if line == "npm run dev" {
			argv = []string{"npm run dev", "", ""}
		}
		v, _ := rs.Detect(argv, cwd, tree(argv...).process(20, 10))
		if v.Trusted != trusted || trusted && strings.Join(v.Command, " ") != want {
			t.Errorf("%s in %s: %+v", line, cwd, v)
		}
	}
	check("ssh devbox", "/", true, "ssh devbox")
	check("ssh build1", "/", true, "ssh build1")
	check("ssh prod", "/", false, "")
	check("ssh devbox ls", "/", false, "")
	check("ssh -A devbox", "/", false, "")
	check("htop", "/", true, "htop")
	check("htop -d 10", "/", false, "")
	check("nvim main.go", "/home/u/code/rex", true, "nvim main.go")
	check("nvim main.go", "/home/u", false, "")
	check("nvim ../../.ssh/id_ed25519", "/home/u/code/rex", false, "")
	check("npm run dev", "/", true, "npm run dev")
	if v, _ := rs.Detect([]string{"npm run dev"}, "/", tree("npm run dev").process(20, 10)); !reflect.DeepEqual(v.Command, []string{"npm", "run", "dev"}) {
		t.Errorf("run: %+v", v)
	}

	// Only in a detect rule.
	for _, c := range []struct {
		rule map[string]any
		msg  string
	}{
		{map[string]any{"command": []any{"ssh", map[string]any{"__rexmatch": "any"}}}, "rex.match.any needs detect = true"},
		{map[string]any{"command": []any{"x"}, "run": []any{"y"}}, "run needs detect = true"},
	} {
		got := Build([]Op{{Key: "resume.trust.r", Value: c.rule, Source: "f:1"}}, "/h")
		if len(got.Diagnostics) != 1 || !strings.Contains(got.Diagnostics[0].Message, c.msg) {
			t.Errorf("%v: %v", c.rule, got.Diagnostics)
		}
	}
	// A report never matches rex.match.any.
	if v := sshRules(t).Check([]string{"ssh", "devbox"}, "/", tree("ssh", "devbox").process(20, 10)); v.Trusted || v.Reason != NoRule {
		t.Errorf("a report against rex.match.any: %+v", v)
	}
}

func TestCheckSavedDetected(t *testing.T) {
	rs := sshRules(t)
	if v := rs.CheckSavedDetected([]string{"ssh", "-A", "devbox"}, "/", "ssh"); !v.Trusted {
		t.Errorf("saved: %+v", v)
	}
	if v := rs.CheckSavedDetected([]string{"ssh", "-v", "devbox"}, "/", "ssh"); v.Trusted {
		t.Errorf("a dropped flag saved: %+v", v)
	}
	// detect turned off: not again.
	off := Build([]Op{{Key: "resume.trust.ssh", Value: map[string]any{"command": []any{"ssh", "devbox"}}}}, "/h")
	if v := off.CheckSavedDetected([]string{"ssh", "devbox"}, "/", "ssh"); v.Trusted {
		t.Errorf("detect off: %+v", v)
	}
}
