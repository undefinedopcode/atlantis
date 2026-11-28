package server

import (
	"syscall"
	"time"

	"github.com/undefinedopcode/atlantis/internal/model"
	"github.com/undefinedopcode/atlantis/internal/proc"
	"github.com/undefinedopcode/atlantis/internal/resume"
	"github.com/undefinedopcode/atlantis/internal/term"
)

// Detected programs (API revision 27): every detectEvery, each terminal's
// foreground program is checked against the detect rules (resume.Detect);
// one they name gets a record, which goes about 2 seconds after it leaves
// the foreground (term.Terminal.Detect). Only with program resume on.

const detectEvery = 250 * time.Millisecond

func (s *Server) detector() {
	tick := time.NewTicker(detectEvery)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
		case <-s.stopSaving:
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		var ts []*term.Terminal
		for _, v := range s.sessions {
			for _, b := range v.Blocks {
				if t := termOf(b); t != nil {
					ts = append(ts, t)
				}
			}
		}
		s.mu.Unlock()
		rules := s.resumeRules.Load()
		now := time.Now()
		for _, t := range ts {
			s.detectIn(t, rules, now)
		}
	}
}

func (s *Server) detectIn(t *term.Terminal, rules *resume.Rules, now time.Time) {
	fg, leader := t.Foreground(), t.Pid()
	var argv []string
	cwd := ""
	named := false
	// The shell at its prompt is never a detected program.
	if fg > 0 && fg != leader && rules.HasDetect() {
		argv, cwd = proc.Argv(fg), proc.Cwd(fg)
		if len(argv) > 0 {
			_, named = rules.Detect(argv, cwd, resume.Live(fg, leader))
		}
	}
	t.Detect(fg, argv, cwd, named, now)
}

// detectedVerdict: what the rules in force make of a detected record. A
// program that has exited (its record lingers) can't be looked at; its
// command line was read when it was found.
func (s *Server) detectedVerdict(t *term.Terminal, r term.ResumeRecord) (resume.Verdict, bool) {
	p := resume.Live(r.Pid, t.Pid())
	if syscall.Kill(r.Pid, 0) != nil {
		p.Parent = nil
	}
	return s.resumeRules.Load().Detect(r.Argv, r.Cwd, p)
}

// dropUndetectedLocked: after a reload, detected records the rules no
// longer name go at once (Rex: turning detect off stops it).
func (s *Server) dropUndetectedLocked(b *model.Block) {
	t := termOf(b)
	if t == nil {
		return
	}
	t.DropDetected(func(r term.ResumeRecord) bool {
		_, named := s.detectedVerdict(t, r)
		return named
	})
}
