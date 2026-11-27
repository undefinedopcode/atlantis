package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A tmux session imported: its windows and splits, the active window, each
// pane's scrollback and directory; Claude Code left alone, then (--kill)
// resumed once the tmux session has gone. tmux runs a server of its own
// (tmux -L); a stand-in claude (testdata/fakeclaude) is on the PATH.
func TestImportTmux(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("no tmux")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	for name, pkg := range map[string]string{"claude": "./testdata/fakeclaude", "atlantis": "."} {
		build := exec.Command("go", "build", "-o", filepath.Join(bin, name), pkg)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", name, err, out)
		}
	}
	// The resume helper the import types: a real atlantis, not this test.
	helperExecutable = func() (string, error) { return filepath.Join(bin, "atlantis"), nil }
	t.Cleanup(func() { helperExecutable = os.Executable })
	pidFile := filepath.Join(dir, "claude.pid")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SHELL", "/bin/sh")
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	t.Setenv("REX_CONFIG", filepath.Join(dir, "none.lua")) // the built-in resume rules
	t.Setenv("FAKE_CLAUDE_PIDFILE", pidFile)
	ts := startTestServer(t, "")

	sock := fmt.Sprintf("atlantis-import-%d", time.Now().UnixNano())
	tmux := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("tmux", append([]string{"-L", sock}, args...)...).Output()
		if err != nil {
			t.Fatalf("tmux %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	tmux("-f", "/dev/null", "new-session", "-d", "-s", "work", "-n", "code", "-x", "120", "-y", "40", "-c", "/tmp", "exec /bin/sh")
	t.Cleanup(func() { exec.Command("tmux", "-L", sock, "kill-server").Run() })
	tmux("send-keys", "-t", "=work:code.0", "echo marker-$((6*7))", "Enter")
	tmux("split-window", "-h", "-t", "=work:code", "-c", "/", "exec /bin/sh")
	tmux("send-keys", "-t", "=work:code.1", "claude --model sonnet", "Enter")
	tmux("new-window", "-t", "=work", "-n", "logs", "-c", "/tmp", "exec /bin/sh")
	tmux("select-window", "-t", "=work:code")

	// The stand-in claude running, and its hook's record for the pane.
	var pid int
	for deadline := time.Now().Add(5 * time.Second); pid == 0 && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		data, _ := os.ReadFile(pidFile)
		pid, _ = strconv.Atoi(string(data))
	}
	if pid == 0 {
		t.Fatal("the stand-in claude didn't start")
	}
	os.Remove(pidFile)
	paneTTY := tmux("display-message", "-p", "-t", "=work:code.1", "#{pane_tty}")
	id := "0b6f2c1e-6d0a-4c4e-9a53-2f7c0d8e5b41"
	rec, _ := json.Marshal(claudeRecord{Argv: []string{"claude", "--resume", id, "--model", "sonnet"}, Pid: pid, Cwd: "/", TTY: paneTTY, Time: time.Now().Unix()})
	os.MkdirAll(claudeRecordsDir(), 0o700)
	if err := os.WriteFile(claudeRecordFile(paneTTY), rec, 0o600); err != nil {
		t.Fatal(err)
	}

	blocks := func(label string) []string {
		return strings.Fields(ts.ok(t, "block", "ls", "-s", label, "-q", "--short=false"))
	}
	screen := func(label, want string) string {
		t.Helper()
		var all string
		for i := 0; i < 100; i++ {
			all = ""
			for _, b := range blocks(label) {
				all += ts.ok(t, "capture", "--trim", "-s", label, "-b", b) + "\n--\n"
			}
			if strings.Contains(all, want) {
				return all
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("no %q in %s's blocks:\n%s", want, label, all)
		return ""
	}

	// Without --kill: everything but claude, which is still running.
	code, out, errOut := ts.run(t, "import", "tmux", "work", "-L", sock, "--label", "first")
	if code != 0 {
		t.Fatalf("import: %d %s%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "claude isn't restarted: it's still running there; --kill moves it") {
		t.Fatalf("notes: %s", errOut)
	}
	if n := len(blocks("first")); n != 3 {
		t.Fatalf("%d blocks", n)
	}
	screen("first", "marker-42")
	windows := ts.jsonOf(t, "window", "ls", "-s", "first")
	var labels []string
	active := ""
	for _, w := range list(windows, "windows") {
		labels = append(labels, str(w, "label"))
		if w["active"] == true {
			active = str(w, "label")
		}
	}
	if strings.Join(labels, ",") != "code,logs" || active != "code" {
		t.Fatalf("windows %v, active %q", labels, active)
	}
	if out := tmux("list-sessions", "-F", "#{session_name}"); out != "work" {
		t.Fatalf("tmux sessions after import: %q", out)
	}

	// With --kill: the tmux session ends, and claude comes back here.
	code, out, errOut = ts.run(t, "import", "tmux", "-L", sock, "--kill", "--label", "moved")
	if code != 0 {
		t.Fatalf("import --kill: %d %s%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "resuming claude") {
		t.Fatalf("notes: %s", errOut)
	}
	if err := exec.Command("tmux", "-L", sock, "has-session", "-t", "=work").Run(); err == nil {
		t.Fatal("the tmux session is still there")
	}
	screen("moved", "fake-claude: --resume "+id+" --model sonnet")
	screen("moved", "marker-42")
	// The scrollback and resume files are used up.
	if left, _ := filepath.Glob(filepath.Join(defaultStateDir(), "import", "*")); len(left) != 0 {
		time.Sleep(time.Second)
		if left, _ = filepath.Glob(filepath.Join(defaultStateDir(), "import", "*")); len(left) != 0 {
			t.Fatalf("left behind: %v", left)
		}
	}
}

// A record is believed only while its process is claude on that terminal.
func TestClaudeRecordFor(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if _, why := claudeRecordFor("/dev/pts/999"); !strings.HasPrefix(why, "no record") {
		t.Fatalf("no file: %q", why)
	}
	os.MkdirAll(claudeRecordsDir(), 0o700)
	write := func(r claudeRecord) {
		data, _ := json.Marshal(r)
		os.WriteFile(claudeRecordFile("/dev/pts/999"), data, 0o600)
	}
	write(claudeRecord{Argv: []string{"claude", "--resume", "x"}, Pid: os.Getpid(), TTY: "/dev/pts/999"})
	if rec, why := claudeRecordFor("/dev/pts/999"); rec != nil || why != "its record is for another process" {
		t.Fatalf("another process's terminal: %v %q", rec, why)
	}
	os.WriteFile(claudeRecordFile("/dev/pts/999"), []byte("{"), 0o600)
	if rec, why := claudeRecordFor("/dev/pts/999"); rec != nil || why != "its record can't be read" {
		t.Fatalf("garbage: %v %q", rec, why)
	}
	if got := claudeRecordFile("/dev/ttys004"); filepath.Base(got) != "dev-ttys004.json" {
		t.Fatalf("file name %s", got)
	}
}
