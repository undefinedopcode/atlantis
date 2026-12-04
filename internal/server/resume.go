package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/pkg/proc"
	"github.com/undefinedopcode/atlantis/pkg/resume"
	"github.com/undefinedopcode/atlantis/pkg/term"
)

// Program resume (OSC 7577; the terminal side is in term/resume.go).
//
// With Options.ProgramResume, each terminal's first process gets a token
// to sign reports with. When sessions are saved, a terminal's most recent
// live record goes with it, if a trust rule (package resume) trusts it:
// the command as the rule has it, and its directory (the record's, else
// the owner's own). On restore the rules in force then must trust it too,
// and:
//
//   - If the owner was the terminal's first process (a block started with
//     a command), the command is the restored block's first process again.
//   - Otherwise the shell starts as usual and, once it is ready for input
//     (a prompt, or quiet), runs the command as a foreground job: it types
//     the helper (Options.ResumeHelper, "atlantis _resume FILE"), which
//     reads the argv from a file only the user can read and execs it. The
//     argv never becomes shell source, and a shell function can't shadow
//     the program.
//   - A record's own directory having gone means no resume; a resume that
//     fails isn't tried again.

// resumeOf is a terminal's record to save, or nil: its most recent, if a
// rule trusts it, as the rule has it (resumeVerdict). One no rule trusts
// when the server stops is never saved.
func (s *Server) resumeOf(t *term.Terminal) map[string]any {
	recs := t.ResumeRecords()
	if len(recs) == 0 {
		return nil
	}
	r := recs[0]
	v, cwd := s.resumeVerdict(t, r)
	if !v.Trusted {
		return nil
	}
	argv := make([]any, len(v.Command))
	for i, a := range v.Command {
		argv[i] = a
	}
	out := map[string]any{"argv": argv, "first": r.First, "rule": v.Rule}
	if env := s.resumeEnv(v, r.Pid); len(env) > 0 {
		out["env"] = strs(env) // the rule's again at the restore
	}
	if r.Source == "detected" {
		out["detected"] = true // checked again at the restore by the detect rule (CheckSavedDetected)
	}
	if r.Cwd != "" {
		out["cwd"], out["cwd_given"] = r.Cwd, true
	} else if cwd != "" {
		out["cwd"] = cwd
	}
	return out
}

// resumeEnv: the variables a trusted record's rule keeps, from its owner's
// environment as the owner started (API revision 31).
func (s *Server) resumeEnv(v resume.Verdict, pid int) []string {
	if !v.Trusted {
		return nil
	}
	r := s.resumeRules.Load().Rule(v.Rule)
	if r == nil || len(r.Env) == 0 {
		return nil
	}
	return r.EnvFrom(proc.Environ(pid))
}

// resumeVerdict: what the rules in force make of a live record, and the
// directory it would resume in.
func (s *Server) resumeVerdict(t *term.Terminal, r term.ResumeRecord) (resume.Verdict, string) {
	cwd := r.Cwd
	if cwd == "" {
		cwd = proc.Cwd(r.Pid)
	}
	if r.Source == "detected" {
		v, _ := s.detectedVerdict(t, r)
		return v, cwd
	}
	return s.resumeRules.Load().Check(r.Argv, cwd, resume.Live(r.Pid, t.Pid())), cwd
}

// resumePlan: what a saved record asks for, if it can be done.
type resumePlan struct {
	argv  []string
	cwd   string
	env   []string // NAME=value, as the rule in force keeps them
	first bool
}

func (s *Server) planResume(extra map[string]any) (*resumePlan, string) {
	r, _ := extra["resume"].(map[string]any)
	if r == nil || !s.opts.ProgramResume {
		return nil, ""
	}
	raw, _ := r["argv"].([]any)
	p := &resumePlan{}
	for _, a := range raw {
		str, ok := a.(string)
		if !ok {
			return nil, ""
		}
		p.argv = append(p.argv, str)
	}
	if len(p.argv) == 0 || p.argv[0] == "" {
		return nil, ""
	}
	p.first, _ = r["first"].(bool)
	p.cwd, _ = r["cwd"].(string)
	name := filepath.Base(p.argv[0])
	// The rules in force now decide, as at the save.
	v := s.resumeRules.Load().CheckSaved(p.argv, p.cwd)
	if detected, _ := r["detected"].(bool); detected {
		rule, _ := r["rule"].(string)
		v = s.resumeRules.Load().CheckSavedDetected(p.argv, p.cwd, rule)
	}
	if !v.Trusted {
		reason := "not_trusted"
		if v.Reason == resume.ConfigIncomplete {
			reason = "settings_incomplete"
		}
		s.opts.Logf("terminal: not resuming saved program, starting a shell program=%s reason=%s trust_reason=%s rule=%q",
			name, reason, v.Reason, v.Rule)
		return nil, fmt.Sprintf("not resuming %s: no rule trusts it (%s)", name, v.Reason)
	}
	// The variables saved with it, as far as the rule in force now keeps
	// them.
	saved, _ := r["env"].([]any)
	var env []string
	for _, e := range saved {
		if str, ok := e.(string); ok {
			env = append(env, str)
		}
	}
	p.env = s.resumeRules.Load().Rule(v.Rule).EnvFrom(env)
	s.opts.Logf("terminal: resuming saved program program=%s rule=%s", name, v.Rule)
	if p.cwd != "" {
		if fi, err := os.Stat(p.cwd); err != nil || !fi.IsDir() {
			if given, _ := r["cwd_given"].(bool); given {
				return nil, fmt.Sprintf("not resuming %s: %s has gone", name, p.cwd)
			}
			p.cwd = ""
		}
	}
	if !p.first && len(s.opts.ResumeHelper) == 0 {
		return nil, fmt.Sprintf("not resuming %s: no helper to run it with", name)
	}
	return p, ""
}

// typeResume runs the plan in a restored shell, once it is ready.
func (s *Server) typeResume(t *term.Terminal, p *resumePlan) {
	dir := filepath.Join(s.opts.StateDir, "resume")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.opts.Logf("resume: %v", err)
		return
	}
	b := make([]byte, 12)
	rand.Read(b)
	file := filepath.Join(dir, hex.EncodeToString(b)+".json")
	f := map[string]any{"argv": p.argv, "cwd": p.cwd}
	if len(p.env) > 0 {
		f["env"] = p.env
	}
	data, _ := json.Marshal(f)
	if err := os.WriteFile(file, data, 0o600); err != nil {
		s.opts.Logf("resume: %v", err)
		return
	}
	words := append(append([]string{}, s.opts.ResumeHelper...), file)
	for i, w := range words {
		words[i] = shellQuote(w)
	}
	// A leading space keeps it out of history, in shells that do that.
	line := " " + strings.Join(words, " ") + "\r"
	t.WhenReady(5*time.Second, 400*time.Millisecond, func() {
		if err := t.Write([]byte(line)); err != nil {
			os.Remove(file)
		}
	})
}

// clearResumeFiles: helpers' files left by the last run go.
func (s *Server) clearResumeFiles() {
	dir := filepath.Join(s.opts.StateDir, "resume")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func resumeText(argv []string) string {
	words := make([]string, len(argv))
	for i, a := range argv {
		words[i] = shellQuote(a)
	}
	text := strings.Join(words, " ")
	if len(text) > 80 {
		text = text[:77] + "..."
	}
	return text
}
