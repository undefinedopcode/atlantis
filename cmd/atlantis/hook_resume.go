package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/undefinedopcode/atlantis/internal/proc"
	"github.com/undefinedopcode/atlantis/internal/resume"
)

// Claude Code doesn't report how to start it again (OSC 7577) itself, so
// its SessionStart hook does it for it: "claude --resume <session>" and the
// flags Claude Code was started with that the built-in rule keeps, signed
// with the terminal's token (OSC7577_TOKEN) and written to the terminal, as
// from Claude Code's process. Any terminal that gives out a token takes it:
// atlantis's, Rex's, PuddleJumper's local tabs.
//
// Nothing is reported for a run that isn't an interactive session in this
// terminal (claude -p, a flag the rule doesn't list), or when the hook
// can't find Claude Code above it.

var hookUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// hookInput: the JSON Claude Code gives a hook on standard input.
type hookInput struct {
	SessionID string `json:"session_id"`
	Cwd       string `json:"cwd"`
}

// readHookInput reads it, if it comes within a second (a hook run by hand
// from a terminal gives none).
func readHookInput(r *os.File) hookInput {
	var in hookInput
	if fi, err := r.Stat(); err != nil || fi.Mode()&os.ModeCharDevice != 0 {
		return in
	}
	done := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(io.LimitReader(r, 1<<20))
		done <- data
	}()
	select {
	case data := <-done:
		json.Unmarshal(data, &in)
	case <-time.After(time.Second):
	}
	return in
}

// claudeAbove: the Claude Code process this hook runs under, and its
// arguments after the program: the nearest process above that is claude.
// (Not CLAUDE_PID: one inherited from a Claude Code further out, a claude
// started from another's shell, would name that one. And not by session:
// Claude Code starts its hooks in a session of their own, with no
// terminal.)
func claudeAbove(rule *resume.Rule) (int, []string) {
	for pid, i := os.Getppid(), 0; pid > 1 && i < 32; pid, i = proc.Parent(pid), i+1 {
		if args, ok := resume.ProgramArgs(rule, resume.Live(pid, 0)); ok {
			return pid, args
		}
	}
	return 0, nil
}

// claudeResumeArgv: the Claude Code process above this hook, and the
// command that resumes its session (claude --resume <id> and the flags the
// rule keeps), or why there is none.
func claudeResumeArgv(in hookInput) (int, []string, string) {
	if !hookUUID.MatchString(in.SessionID) {
		return 0, nil, "no session id from Claude Code"
	}
	rule := resume.ClaudeRule()
	pid, args := claudeAbove(rule)
	if pid == 0 {
		return 0, nil, "no claude process above this hook"
	}
	argv, reason := resume.Report(rule, []string{"claude", "--resume", strings.ToLower(in.SessionID)}, args)
	if reason != "" {
		return 0, nil, "claude's flags: " + reason
	}
	return pid, argv, ""
}

// claudeResumeReport is the OSC 7577 sequence to write, or "" and why not.
func claudeResumeReport(in hookInput, token string, now time.Time) (string, string) {
	if token == "" {
		return "", "the terminal gave no OSC7577_TOKEN"
	}
	pid, argv, why := claudeResumeArgv(in)
	if why != "" {
		return "", why
	}
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = base64.StdEncoding.EncodeToString([]byte(a))
	}
	body := fmt.Sprintf("pid=%d:time=%d:argv=%s", pid, now.Unix(), strings.Join(parts, ","))
	if cwd := proc.Cwd(pid); cwd != "" {
		body += ":cwd=" + base64.StdEncoding.EncodeToString([]byte(cwd))
	}
	mac := sha256.Sum256([]byte(body + ":" + token))
	return "\x1b]7577;" + body + ":mac=" + hex.EncodeToString(mac[:]) + "\x1b\\", ""
}

// terminalOf opens the terminal to report on: Claude Code's own (the hook
// has none of its own: it runs in a session of its own), else ours.
func terminalOf(pid int) (*os.File, error) {
	if t := proc.TTY(pid); t != "" {
		if f, err := os.OpenFile(t, os.O_WRONLY|unix.O_NOCTTY, 0); err == nil {
			return f, nil
		}
	}
	if f, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err == nil {
		return f, nil
	}
	return nil, fmt.Errorf("no terminal to report on (claude's, pid %d, or the hook's)", pid)
}

// reportClaudeResume does it; why it didn't goes to the log with
// ATLANTIS_HOOK_DEBUG set.
func reportClaudeResume(in hookInput) {
	seq, why := claudeResumeReport(in, os.Getenv("OSC7577_TOKEN"), time.Now())
	if seq != "" {
		pid, _ := claudeAbove(resume.ClaudeRule())
		f, err := terminalOf(pid)
		if err == nil {
			_, err = f.WriteString(seq)
			f.Close()
		}
		if err != nil {
			why = err.Error()
		}
	}
	if why != "" && os.Getenv("ATLANTIS_HOOK_DEBUG") != "" {
		fmt.Fprintln(os.Stderr, "atlantis skill hook: not reporting Claude Code's resume command:", why)
	}
}
