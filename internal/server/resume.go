package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/undefinedopcode/atlantis/internal/term"
)

// Program resume (OSC 7577; the terminal side is in term/resume.go).
//
// With Options.ProgramResume, each terminal's first process gets a token
// to sign reports with. When sessions are saved, a terminal's most recent
// live record goes with it: its argv, and its directory (the record's, else
// the owner's own). On restore:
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

// resumeOf is a terminal's record to save, or nil.
func resumeOf(t *term.Terminal) map[string]any {
	recs := t.ResumeRecords()
	if len(recs) == 0 {
		return nil
	}
	r := recs[0]
	argv := make([]any, len(r.Argv))
	for i, a := range r.Argv {
		argv[i] = a
	}
	out := map[string]any{"argv": argv, "first": r.First}
	if r.Cwd != "" {
		out["cwd"], out["cwd_given"] = r.Cwd, true
	} else if d, err := os.Readlink("/proc/" + strconv.Itoa(r.Pid) + "/cwd"); err == nil {
		out["cwd"] = d
	}
	return out
}

// resumePlan: what a saved record asks for, if it can be done.
type resumePlan struct {
	argv  []string
	cwd   string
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
	data, _ := json.Marshal(map[string]any{"argv": p.argv, "cwd": p.cwd})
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
