package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// terminal.process_changed (term/process.go): a command starting in the
// shell and ending are each one event, generation counting from 1; the
// same pid running another program (exec) is a change too, seen once it
// writes; ancestors run from the foreground's parent up to the terminal's
// program, and are left out for the program itself; after the program
// exits the foreground is null.
func TestProcessChanged(t *testing.T) {
	for _, p := range []string{"sleep", "python3", "awk"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("no " + p)
		}
	}
	exeName := func(p string) string {
		path, _ := exec.LookPath(p)
		if real, err := filepath.EvalSymlinks(path); err == nil {
			path = real
		}
		return filepath.Base(path)
	}
	// Sleeps without a word, then becomes awk, which writes and waits.
	script := filepath.Join(t.TempDir(), "become.py")
	os.WriteFile(script, []byte("import os, time\ntime.sleep(0.4)\n"+
		"os.execvp('awk', ['awk', 'BEGIN { print \"became awk\"; system(\"sleep 0.6\") }'])\n"), 0o644)

	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "all"})
	shell := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{
		"command": []any{"sh", "-i"}, "exit": map[string]any{"on_completion": false}}}}
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": shell}}})
	sid := created["session_id"].(string)
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)
	r.must("session.attach", map[string]any{"session_id": sid})
	write := func(s string) {
		r.must("com.superlogical.terminal.write", map[string]any{"session_id": sid, "block_id": block,
			"args": map[string]any{"data": s}})
	}
	gen := 0.0
	next := func() (map[string]any, []any) {
		t.Helper()
		for {
			ev := r.event("block_event")
			if ev["name"] != "process_changed" || ev["block_id"] != block {
				continue
			}
			p := ev["payload"].(map[string]any)
			if g := p["generation"].(float64); g != gen+1 {
				t.Fatalf("generation %v after %v", g, gen)
			}
			gen++
			for k := range p {
				if k != "generation" && k != "foreground" && k != "ancestors" {
					t.Fatalf("field %q: %v", k, p)
				}
			}
			fg, _ := p["foreground"].(map[string]any)
			anc, _ := p["ancestors"].([]any)
			return fg, anc
		}
	}
	var shellPid any
	expect := func(name string) {
		t.Helper()
		fg, anc := next()
		if fg == nil || fg["name"] != name {
			t.Fatalf("generation %v: foreground %v, want %s", gen, fg, name)
		}
		if shellPid == nil {
			shellPid = fg["pid"] // generation 1 is the shell itself
		}
		switch {
		case fg["pid"] == shellPid && anc != nil:
			t.Fatalf("the program itself has no ancestors: %v", anc)
		case fg["pid"] != shellPid && (len(anc) == 0 || anc[len(anc)-1].(map[string]any)["pid"] != shellPid):
			t.Fatalf("%s: ancestors %v should end with the shell", name, anc)
		}
	}

	sh := exeName("sh")
	expect(sh) // at its prompt
	write("sleep 0.5\r")
	expect("sleep")
	expect(sh)
	write("python3 " + script + "\r")
	expect(exeName("python3"))
	expect(exeName("awk")) // same pid, another program
	expect(sh)

	write("exit\r")
	for {
		ev := r.event("block_event")
		if ev["block_id"] == block && ev["name"] == "child_exited" {
			break
		}
	}
	write("x") // input to the exited program: a look finds nothing
	for {
		fg, _ := next()
		if fg == nil {
			break
		}
	}
	proc := r.must("com.superlogical.terminal.process", map[string]any{"session_id": sid, "block_id": block, "args": map[string]any{}})
	if _, ok := proc["generation"]; ok {
		t.Fatal("Rex's process reply has no generation")
	}
}

// A program that never writes still gets generation 1, when it starts.
func TestProcessChangedSilent(t *testing.T) {
	_, url := start(t)
	r := connect(t, url, nil)
	r.must("session.bootstrap", map[string]any{"event_scope": "all"})
	silent := map[string]any{"block": map[string]any{"flavor": shellFlavor, "options": map[string]any{
		"command": []any{"sleep", "5"}}}}
	created := r.must("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": silent}}})
	block := created["initial_windows"].([]any)[0].(map[string]any)["block_ids"].([]any)[0].(string)
	for {
		ev := r.event("block_event")
		if ev["name"] != "process_changed" || ev["block_id"] != block {
			continue
		}
		p := ev["payload"].(map[string]any)
		fg, _ := p["foreground"].(map[string]any)
		if p["generation"] != 1.0 || fg == nil || fg["name"] != "sleep" || p["ancestors"] != nil {
			t.Fatalf("first process_changed: %v", p)
		}
		return
	}
}

// script, as Rex finds it: an interpreter's first argument that isn't an
// option, if it is a file, made absolute without resolving links.
func TestScriptOf(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.py"), nil, 0o644)
	os.Symlink(filepath.Join(dir, "a.py"), filepath.Join(dir, "link.py"))
	for _, c := range []struct {
		name string
		argv []string
		want string
	}{
		{"python3.14", []string{"python3", filepath.Join(dir, "a.py")}, filepath.Join(dir, "a.py")},
		{"python3.14", []string{"python3", "./a.py"}, filepath.Join(dir, "a.py")},
		{"python3.14", []string{"python3", "-u", "../" + filepath.Base(dir) + "/a.py"}, filepath.Join(dir, "a.py")},
		{"python3.14", []string{"python3", "link.py"}, filepath.Join(dir, "link.py")},
		{"python3.14", []string{"python3", "--", "a.py"}, filepath.Join(dir, "a.py")},
		{"python3.14", []string{"python3", "-m", "timeit"}, ""},
		{"python3.14", []string{"python3", "-c", "pass"}, ""},
		{"python3.14", []string{"python3", "-X", "dev", "a.py"}, ""}, // "dev" isn't a file
		{"node", []string{"node", "--no-warnings", "a.py"}, filepath.Join(dir, "a.py")},
		{"perl", []string{"perl", "-w", "a.py"}, filepath.Join(dir, "a.py")},
		{"ruby", []string{"ruby", "a.py"}, filepath.Join(dir, "a.py")},
		{"bash", []string{"bash", "a.py"}, ""}, // no script for a shell
		{"lua", []string{"lua", "a.py"}, ""},
		{"python3.14", []string{"python3", "missing.py"}, ""},
	} {
		if got := scriptOf(c.name, c.argv, dir); got != c.want {
			t.Errorf("%s %v: %q, want %q", c.name, c.argv, got, c.want)
		}
	}
}

// invoked_path: argv0 found as the shell found it, only when it is the
// executable itself.
func TestInvokedPath(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	exe, _ := filepath.EvalSymlinks(sh)
	me := os.Getpid() // our PATH
	if got := invokedPath(me, "sh", "/", exe); got != sh {
		t.Errorf("sh on PATH: %q, want %q", got, sh)
	}
	if got := invokedPath(me, "-sh", "/", exe); got != sh {
		t.Errorf("a login shell's -sh: %q, want %q", got, sh)
	}
	if got := invokedPath(me, filepath.Dir(sh)+"/../"+filepath.Base(filepath.Dir(sh))+"/sh", "/", exe); got != sh {
		t.Errorf("a path with ..: %q, want %q", got, sh)
	}
	if got := invokedPath(me, "sh", "/", "/proc/self/exe-not"); got != "" {
		t.Errorf("not the executable: %q", got)
	}
}
